<?php
/**
 * Plugin Name: Swamp Fence White-Box Telemetry Sensor (MU-Plugin)
 * Description: Zero-interference per-request white-box sensor for the Swamp Fence local Docker oracle.
 * Version: 0.1.0
 *
 * Activates ONLY when a valid `X-SF-Trace-Id` header and constant-time verified
 * `X-SF-Lab-Secret` header match the container's `SF_LAB_SECRET` environment variable.
 * Emits atomic JSON traces to `/var/www/html/wp-content/sf-runtime/traces/<trace_id>.json`.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

final class SF_Telemetry_Sensor {

    /** @var bool */
    private static $active = false;

    /** @var string */
    private static $trace_id = '';

    /** @var float */
    private static $start_microtime = 0.0;

    /** @var array<string, mixed> */
    private static $actor_init = array(
        'id'    => 0,
        'login' => '',
        'roles' => array(),
    );

    /** @var array<string, mixed> */
    private static $route_info = array(
        'is_ajax'                 => false,
        'ajax_action'             => null,
        'ajax_has_priv_hook'      => false,
        'ajax_has_nopriv_hook'    => false,
        'is_rest'                 => false,
        'rest_route'              => null,
        'rest_callback'           => null,
        'rest_permission_callback'=> null,
    );

    /** @var array<int, array<string, mixed>> */
    private static $capability_checks = array();

    /** @var array<int, array<string, mixed>> */
    private static $nonce_checks = array();

    /** @var array<int, array<string, mixed>> */
    private static $sql_queries = array();

    /** @var array<int, array<string, mixed>> */
    private static $mutations = array();

    /** @var array<int, array<string, mixed>> */
    private static $auth_events = array();

    /** @var array<int, array<string, mixed>> */
    private static $php_errors = array();

    /** @var array<int, array<string, mixed>> */
    private static $outbound_http = array();

    /** @var array<int, array<string, mixed>> */
    private static $redirects = array();

    /** @var array<int, array<string, mixed>> */
    private static $emails = array();

    /** @var callable|null */
    private static $prev_error_handler = null;

    private const MAX_CAP_EVENTS   = 250;
    private const MAX_NONCE_EVENTS = 100;
    private const MAX_SQL_EVENTS   = 300;
    private const MAX_MUTATIONS    = 250;
    private const MAX_PHP_ERRORS   = 100;
    private const MAX_HTTP_EVENTS  = 50;
    private const MAX_REDIRECTS    = 20;
    private const MAX_EMAILS       = 20;

    public static function boot(): void {
        $expected_secret = getenv( 'SF_LAB_SECRET' );
        if ( ! is_string( $expected_secret ) || $expected_secret === '' || $expected_secret === 'sf_uninitialized_secret' ) {
            return;
        }

        $provided_secret = isset( $_SERVER['HTTP_X_SF_LAB_SECRET'] ) ? (string) $_SERVER['HTTP_X_SF_LAB_SECRET'] : '';
        if ( $provided_secret === '' || ! hash_equals( $expected_secret, $provided_secret ) ) {
            return;
        }

        $trace_id = isset( $_SERVER['HTTP_X_SF_TRACE_ID'] ) ? (string) $_SERVER['HTTP_X_SF_TRACE_ID'] : '';
        if ( ! preg_match( '/^[A-Za-z0-9_-]{6,64}$/', $trace_id ) ) {
            return;
        }

        self::$active          = true;
        self::$trace_id        = $trace_id;
        self::$start_microtime = microtime( true );

        self::$prev_error_handler = set_error_handler( array( __CLASS__, 'on_php_error' ) );
        register_shutdown_function( array( __CLASS__, 'on_shutdown' ) );

        self::register_hooks();
    }

    public static function is_active(): bool {
        return self::$active;
    }

    private static function register_hooks(): void {
        add_action( 'init', array( __CLASS__, 'on_init' ), 1 );
        add_filter( 'user_has_cap', array( __CLASS__, 'on_user_has_cap' ), 99999, 4 );

        add_action( 'check_ajax_referer', array( __CLASS__, 'on_check_ajax_referer' ), 10, 2 );
        add_action( 'check_admin_referer', array( __CLASS__, 'on_check_admin_referer' ), 10, 2 );

        add_filter( 'query', array( __CLASS__, 'on_sql_query' ), 99999 );
        add_filter( 'rest_dispatch_request', array( __CLASS__, 'on_rest_dispatch' ), 10, 4 );

        // Authoritative mutation hooks
        add_action( 'added_option', array( __CLASS__, 'on_added_option' ), 10, 2 );
        add_action( 'updated_option', array( __CLASS__, 'on_updated_option' ), 10, 3 );
        add_action( 'deleted_option', array( __CLASS__, 'on_deleted_option' ), 10, 1 );

        add_action( 'added_user_meta', array( __CLASS__, 'on_user_meta_change' ), 10, 4 );
        add_action( 'updated_user_meta', array( __CLASS__, 'on_user_meta_change' ), 10, 4 );
        add_action( 'deleted_user_meta', array( __CLASS__, 'on_user_meta_delete' ), 10, 4 );

        add_action( 'user_register', array( __CLASS__, 'on_user_register' ), 10, 2 );
        add_action( 'set_user_role', array( __CLASS__, 'on_set_user_role' ), 10, 3 );
        add_action( 'delete_user', array( __CLASS__, 'on_delete_user' ), 10, 1 );
        add_action( 'set_auth_cookie', array( __CLASS__, 'on_set_auth_cookie' ), 10, 6 );

        add_action( 'save_post', array( __CLASS__, 'on_save_post' ), 10, 3 );
        add_action( 'deleted_post', array( __CLASS__, 'on_deleted_post' ), 10, 1 );
        add_action( 'delete_attachment', array( __CLASS__, 'on_delete_attachment' ), 10, 1 );
        add_action( 'added_post_meta', array( __CLASS__, 'on_post_meta_change' ), 10, 4 );
        add_action( 'updated_post_meta', array( __CLASS__, 'on_post_meta_change' ), 10, 4 );
        add_action( 'deleted_post_meta', array( __CLASS__, 'on_post_meta_delete' ), 10, 4 );

        add_filter( 'http_request_args', array( __CLASS__, 'on_http_request_args' ), 9999, 2 );
        add_filter( 'wp_redirect', array( __CLASS__, 'on_wp_redirect' ), 9999, 2 );
        add_filter( 'wp_mail', array( __CLASS__, 'on_wp_mail' ), 9999, 1 );
    }

    public static function on_init(): void {
        self::$actor_init = self::snapshot_current_user();

        if ( defined( 'DOING_AJAX' ) && DOING_AJAX ) {
            global $wp_filter;
            $action = isset( $_REQUEST['action'] ) ? sanitize_text_field( wp_unslash( (string) $_REQUEST['action'] ) ) : '';
            self::$route_info['is_ajax']              = true;
            self::$route_info['ajax_action']          = $action;
            self::$route_info['ajax_has_priv_hook']   = ( $action !== '' && isset( $wp_filter[ 'wp_ajax_' . $action ] ) );
            self::$route_info['ajax_has_nopriv_hook'] = ( $action !== '' && isset( $wp_filter[ 'wp_ajax_nopriv_' . $action ] ) );
        }
    }

    /**
     * Find the nearest stack frame inside wp-content/plugins/ or wp-content/themes/.
     *
     * @return array<string, mixed>|null
     */
    public static function locate_plugin_caller(): ?array {
        $frames    = debug_backtrace( DEBUG_BACKTRACE_IGNORE_ARGS, 22 );
        $wp_plugin = str_replace( '\\', '/', WP_PLUGIN_DIR ) . '/';
        $wp_theme  = str_replace( '\\', '/', get_theme_root() ) . '/';

        foreach ( $frames as $idx => $frame ) {
            if ( empty( $frame['file'] ) ) {
                continue;
            }
            $file = str_replace( '\\', '/', (string) $frame['file'] );
            if ( strpos( $file, $wp_plugin ) === 0 ) {
                $rel   = substr( $file, strlen( $wp_plugin ) );
                $parts = explode( '/', $rel );
                return array(
                    'origin'   => 'plugin',
                    'slug'     => $parts[0],
                    'file'     => 'wp-content/plugins/' . $rel,
                    'line'     => isset( $frame['line'] ) ? (int) $frame['line'] : 0,
                    'function' => isset( $frames[ $idx + 1 ]['function'] ) ? (string) $frames[ $idx + 1 ]['function'] : '',
                );
            }
            if ( strpos( $file, $wp_theme ) === 0 ) {
                $rel   = substr( $file, strlen( $wp_theme ) );
                $parts = explode( '/', $rel );
                return array(
                    'origin'   => 'theme',
                    'slug'     => $parts[0],
                    'file'     => 'wp-content/themes/' . $rel,
                    'line'     => isset( $frame['line'] ) ? (int) $frame['line'] : 0,
                    'function' => isset( $frames[ $idx + 1 ]['function'] ) ? (string) $frames[ $idx + 1 ]['function'] : '',
                );
            }
        }
        return null;
    }

    /**
     * Observe capability checks without altering results.
     *
     * @param array<string, bool> $allcaps
     * @param array<int, string>  $caps
     * @param array<int, mixed>   $args
     * @param WP_User             $user
     * @return array<string, bool>
     */
    public static function on_user_has_cap( $allcaps, $caps, $args, $user ) {
        if ( count( self::$capability_checks ) >= self::MAX_CAP_EVENTS ) {
            return $allcaps;
        }
        $caller = self::locate_plugin_caller();
        $requested_cap = isset( $args[0] ) ? (string) $args[0] : '';

        // Always record plugin/theme capability checks; also record high-value core checks during REST/AJAX
        if ( $caller !== null || self::$route_info['is_ajax'] || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ) {
            $granted = true;
            if ( is_array( $caps ) && ! empty( $caps ) ) {
                foreach ( $caps as $primitive_cap ) {
                    if ( empty( $allcaps[ $primitive_cap ] ) ) {
                        $granted = false;
                        break;
                    }
                }
            } else {
                $granted = ! empty( $allcaps[ $requested_cap ] );
            }

            self::$capability_checks[] = array(
                'requested_cap'  => $requested_cap,
                'primitive_caps' => is_array( $caps ) ? array_values( $caps ) : array(),
                'user_id'        => ( $user instanceof WP_User ) ? (int) $user->ID : 0,
                'granted'        => $granted,
                // Whether the user's OWN stored/role capabilities already grant this check. `$user->allcaps`
                // is passed to the filter by value, so a runtime grant from another `user_has_cap` filter
                // (capability lending) never writes back here. granted=true + stored_granted=false means the
                // capability was handed to this user at runtime rather than held by its role.
                'stored_granted' => self::stored_capability_granted( $user, $caps ),
                'caller'         => $caller,
            );
        }

        return $allcaps;
    }

    /**
     * Whether the user's stored role capabilities (before any `user_has_cap` filter runs) grant the check.
     *
     * @param mixed $user WP_User passed as the 4th filter argument.
     * @param mixed $caps Primitive capabilities the check requires.
     * @return bool|null Null when it cannot be determined.
     */
    private static function stored_capability_granted( $user, $caps ) {
        if ( ! ( $user instanceof WP_User ) || ! is_array( $caps ) || empty( $caps ) ) {
            return null;
        }

        foreach ( $caps as $primitive_cap ) {
            if ( empty( $user->allcaps[ $primitive_cap ] ) ) {
                return false;
            }
        }

        return true;
    }

    public static function record_nonce_check( string $source, string $action, bool $nonce_present, $result ): void {
        if ( count( self::$nonce_checks ) >= self::MAX_NONCE_EVENTS ) {
            return;
        }
        self::$nonce_checks[] = array(
            'source'        => $source,
            'action'        => $action,
            'nonce_present' => $nonce_present,
            'valid'         => ( false !== $result && 0 !== $result ),
            'return_code'   => ( false === $result ) ? 0 : (int) $result,
            'caller'        => self::locate_plugin_caller(),
        );
    }

    public static function on_check_ajax_referer( $action, $result ): void {
        self::record_nonce_check( 'check_ajax_referer', (string) $action, true, $result );
    }

    public static function on_check_admin_referer( $action, $result ): void {
        self::record_nonce_check( 'check_admin_referer', (string) $action, true, $result );
    }

    public static function on_sql_query( $query ) {
        if ( ! is_string( $query ) || count( self::$sql_queries ) >= self::MAX_SQL_EVENTS ) {
            return $query;
        }
        $caller = self::locate_plugin_caller();
        if ( $caller !== null ) {
            global $wpdb;
            $has_placeholder_escape = false;
            if ( isset( $wpdb ) && is_object( $wpdb ) && method_exists( $wpdb, 'placeholder_escape' ) ) {
                $pe = $wpdb->placeholder_escape();
                if ( is_string( $pe ) && $pe !== '' && strpos( $query, $pe ) !== false ) {
                    $has_placeholder_escape = true;
                }
            }
            self::$sql_queries[] = array(
                'sql'                    => substr( $query, 0, 4000 ),
                'has_placeholder_escape' => $has_placeholder_escape,
                'caller'                 => $caller,
            );
        }
        return $query;
    }

    public static function on_rest_dispatch( $dispatch_result, $request, $route, $handler ) {
        self::$route_info['is_rest']               = true;
        self::$route_info['rest_route']            = is_string( $route ) ? $route : '';
        self::$route_info['rest_callback']         = self::describe_callable( $handler['callback'] ?? null );
        self::$route_info['rest_permission_callback'] = self::describe_callable( $handler['permission_callback'] ?? null );
        return $dispatch_result;
    }

    private static function describe_callable( $cb ): string {
        if ( $cb === null ) {
            return 'NONE';
        }
        if ( is_string( $cb ) ) {
            return $cb;
        }
        if ( is_array( $cb ) && count( $cb ) === 2 ) {
            $cls = is_object( $cb[0] ) ? get_class( $cb[0] ) : (string) $cb[0];
            return $cls . '::' . (string) $cb[1];
        }
        if ( $cb instanceof Closure ) {
            $ref = new ReflectionFunction( $cb );
            return 'Closure@' . str_replace( '\\', '/', (string) $ref->getFileName() ) . ':' . $ref->getStartLine();
        }
        return 'callable';
    }

    private static function is_noisy_option( string $option ): bool {
        if ( strpos( $option, '_transient_' ) === 0 || strpos( $option, '_site_transient_' ) === 0 ) {
            return true;
        }
        return in_array( $option, array( 'cron', 'rewrite_rules', 'auto_updater.lock' ), true );
    }

    private static function push_mutation( string $kind, array $details ): void {
        if ( count( self::$mutations ) >= self::MAX_MUTATIONS ) {
            return;
        }
        $details['kind']   = $kind;
        $details['caller'] = self::locate_plugin_caller();
        self::$mutations[] = $details;
    }

    public static function on_added_option( $option, $value ): void {
        $name = (string) $option;
        if ( self::is_noisy_option( $name ) ) {
            return;
        }
        self::push_mutation(
            'option_added',
            array(
                'option'        => $name,
                'value_preview' => substr( maybe_serialize( $value ), 0, 200 ),
            )
        );
    }

    public static function on_updated_option( $option, $old_value, $value ): void {
        $name = (string) $option;
        if ( self::is_noisy_option( $name ) ) {
            return;
        }
        self::push_mutation(
            'option_updated',
            array(
                'option'            => $name,
                'old_value_preview' => substr( maybe_serialize( $old_value ), 0, 200 ),
                'new_value_preview' => substr( maybe_serialize( $value ), 0, 200 ),
            )
        );
    }

    public static function on_deleted_option( $option ): void {
        $name = (string) $option;
        if ( self::is_noisy_option( $name ) ) {
            return;
        }
        self::push_mutation( 'option_deleted', array( 'option' => $name ) );
    }

    public static function on_user_meta_change( $meta_id, $object_id, $meta_key, $_meta_value ): void {
        $key = (string) $meta_key;
        if ( $key === 'session_tokens' ) {
            return;
        }
        self::push_mutation(
            'user_meta_upserted',
            array(
                'user_id'       => (int) $object_id,
                'meta_key'      => $key,
                'value_preview' => substr( maybe_serialize( $_meta_value ), 0, 200 ),
            )
        );
    }

    public static function on_user_meta_delete( $meta_ids, $object_id, $meta_key, $_meta_value ): void {
        self::push_mutation(
            'user_meta_deleted',
            array(
                'user_id'  => (int) $object_id,
                'meta_key' => (string) $meta_key,
            )
        );
    }

    public static function on_user_register( $user_id, $userdata = array() ): void {
        $role = is_array( $userdata ) && isset( $userdata['role'] ) ? (string) $userdata['role'] : '';
        self::push_mutation(
            'user_registered',
            array(
                'user_id' => (int) $user_id,
                'role'    => $role,
            )
        );
    }

    public static function on_set_user_role( $user_id, $role, $old_roles ): void {
        self::push_mutation(
            'user_role_changed',
            array(
                'user_id'   => (int) $user_id,
                'new_role'  => (string) $role,
                'old_roles' => is_array( $old_roles ) ? array_values( $old_roles ) : array(),
            )
        );
    }

    public static function on_delete_user( $user_id ): void {
        self::push_mutation( 'user_deleted', array( 'user_id' => (int) $user_id ) );
    }

    public static function on_set_auth_cookie( $auth_cookie, $expire, $expiration, $user_id, $scheme, $token ): void {
        self::$auth_events[] = array(
            'event'   => 'set_auth_cookie',
            'user_id' => (int) $user_id,
            'scheme'  => (string) $scheme,
            'caller'  => self::locate_plugin_caller(),
        );
    }

    public static function on_save_post( $post_id, $post, $update ): void {
        if ( wp_is_post_revision( $post_id ) || wp_is_post_autosave( $post_id ) ) {
            return;
        }
        $ptype = is_object( $post ) && isset( $post->post_type ) ? (string) $post->post_type : '';
        self::push_mutation(
            $update ? 'post_updated' : 'post_created',
            array(
                'post_id'   => (int) $post_id,
                'post_type' => $ptype,
            )
        );
    }

    public static function on_deleted_post( $post_id ): void {
        self::push_mutation( 'post_deleted', array( 'post_id' => (int) $post_id ) );
    }

    public static function on_delete_attachment( $post_id ): void {
        self::push_mutation( 'attachment_deleted', array( 'post_id' => (int) $post_id ) );
    }

    public static function on_post_meta_change( $meta_id, $object_id, $meta_key, $_meta_value ): void {
        $key = (string) $meta_key;
        if ( strpos( $key, '_edit_' ) === 0 ) {
            return;
        }
        self::push_mutation(
            'post_meta_upserted',
            array(
                'post_id'       => (int) $object_id,
                'meta_key'      => $key,
                'value_preview' => substr( maybe_serialize( $_meta_value ), 0, 200 ),
            )
        );
    }

    public static function on_post_meta_delete( $meta_ids, $object_id, $meta_key, $_meta_value ): void {
        $key = (string) $meta_key;
        if ( strpos( $key, '_edit_' ) === 0 ) {
            return;
        }
        self::push_mutation(
            'post_meta_deleted',
            array(
                'post_id'  => (int) $object_id,
                'meta_key' => $key,
            )
        );
    }

    public static function on_http_request_args( $parsed_args, $url ) {
        if ( count( self::$outbound_http ) < self::MAX_HTTP_EVENTS ) {
            $method = is_array( $parsed_args ) && isset( $parsed_args['method'] ) ? (string) $parsed_args['method'] : 'GET';
            self::$outbound_http[] = array(
                'url'    => substr( (string) $url, 0, 800 ),
                'method' => $method,
                'caller' => self::locate_plugin_caller(),
            );
        }
        return $parsed_args;
    }

    public static function on_wp_redirect( $location, $status ) {
        if ( count( self::$redirects ) < self::MAX_REDIRECTS ) {
            self::$redirects[] = array(
                'location' => substr( (string) $location, 0, 800 ),
                'status'   => (int) $status,
                'caller'   => self::locate_plugin_caller(),
            );
        }
        return $location;
    }

    public static function on_wp_mail( $atts ) {
        if ( count( self::$emails ) < self::MAX_EMAILS && is_array( $atts ) ) {
            $to = $atts['to'] ?? '';
            self::$emails[] = array(
                'to'      => substr( is_array( $to ) ? implode( ',', $to ) : (string) $to, 0, 200 ),
                'subject' => substr( (string) ( $atts['subject'] ?? '' ), 0, 200 ),
                'caller'  => self::locate_plugin_caller(),
            );
        }
        return $atts;
    }

    public static function on_php_error( int $errno, string $errstr, string $errfile = '', int $errline = 0 ): bool {
        if ( count( self::$php_errors ) < self::MAX_PHP_ERRORS ) {
            $norm_file = str_replace( '\\', '/', $errfile );
            $wp_root   = str_replace( '\\', '/', ABSPATH );
            if ( strpos( $norm_file, $wp_root ) === 0 ) {
                $norm_file = substr( $norm_file, strlen( $wp_root ) );
            }
            self::$php_errors[] = array(
                'errno'   => $errno,
                'message' => substr( $errstr, 0, 500 ),
                'file'    => $norm_file,
                'line'    => $errline,
            );
        }
        if ( is_callable( self::$prev_error_handler ) ) {
            return (bool) call_user_func( self::$prev_error_handler, $errno, $errstr, $errfile, $errline );
        }
        return false;
    }

    /**
     * @return array<string, mixed>
     */
    private static function snapshot_current_user(): array {
        if ( ! function_exists( 'wp_get_current_user' ) ) {
            return array(
                'id'    => 0,
                'login' => '',
                'roles' => array(),
            );
        }
        $u = wp_get_current_user();
        if ( ! ( $u instanceof WP_User ) || ! $u->exists() ) {
            return array(
                'id'    => 0,
                'login' => '',
                'roles' => array(),
            );
        }
        return array(
            'id'    => (int) $u->ID,
            'login' => (string) $u->user_login,
            'roles' => is_array( $u->roles ) ? array_values( $u->roles ) : array(),
        );
    }

    public static function on_shutdown(): void {
        if ( ! self::$active || self::$trace_id === '' ) {
            return;
        }

        global $wpdb;

        $last_error = error_get_last();
        $fatal      = null;
        if ( is_array( $last_error ) && in_array( (int) $last_error['type'], array( E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR ), true ) ) {
            $fatal = array(
                'type'    => (int) $last_error['type'],
                'message' => substr( (string) $last_error['message'], 0, 600 ),
                'file'    => str_replace( '\\', '/', (string) $last_error['file'] ),
                'line'    => (int) $last_error['line'],
            );
        }

        $db_last_error = '';
        $wpdb_recorded_errors = array();
        if ( isset( $wpdb ) && is_object( $wpdb ) ) {
            $db_last_error = isset( $wpdb->last_error ) ? (string) $wpdb->last_error : '';
            if ( ! empty( $wpdb->queries ) && is_array( $wpdb->queries ) ) {
                foreach ( $wpdb->queries as $qentry ) {
                    // WordPress 6.x stores SQL at [0], elapsed at [1], caller trace at [2]
                    if ( is_array( $qentry ) && isset( $qentry[0], $qentry[2] ) ) {
                        $caller_chain = (string) $qentry[2];
                        if ( strpos( $caller_chain, 'wp-content/plugins' ) !== false || $db_last_error !== '' ) {
                            if ( count( $wpdb_recorded_errors ) < 50 && $db_last_error !== '' ) {
                                $wpdb_recorded_errors[] = array(
                                    'sql'          => substr( (string) $qentry[0], 0, 2000 ),
                                    'caller_chain' => substr( $caller_chain, 0, 600 ),
                                );
                            }
                        }
                    }
                }
            }
        }

        if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
            self::$route_info['is_rest'] = true;
        }
        if ( defined( 'DOING_AJAX' ) && DOING_AJAX ) {
            global $wp_filter;
            $act = isset( $_REQUEST['action'] ) ? sanitize_text_field( wp_unslash( (string) $_REQUEST['action'] ) ) : '';
            self::$route_info['is_ajax']              = true;
            self::$route_info['ajax_action']          = $act;
            self::$route_info['ajax_has_priv_hook']   = ( $act !== '' && isset( $wp_filter[ 'wp_ajax_' . $act ] ) );
            self::$route_info['ajax_has_nopriv_hook'] = ( $act !== '' && isset( $wp_filter[ 'wp_ajax_nopriv_' . $act ] ) );
        }

        $elapsed_ms = (int) round( ( microtime( true ) - self::$start_microtime ) * 1000 );
        $status     = http_response_code();

        $trace = array(
            'trace_id'          => self::$trace_id,
            'recorded_at'       => gmdate( 'c' ),
            'elapsed_ms'        => $elapsed_ms,
            'http'              => array(
                'method'      => isset( $_SERVER['REQUEST_METHOD'] ) ? (string) $_SERVER['REQUEST_METHOD'] : 'GET',
                'uri'         => isset( $_SERVER['REQUEST_URI'] ) ? substr( (string) $_SERVER['REQUEST_URI'], 0, 1000 ) : '/',
                'status_code' => is_int( $status ) ? $status : 200,
            ),
            'actor_init'        => self::$actor_init,
            'actor_shutdown'    => self::snapshot_current_user(),
            'route'             => self::$route_info,
            'capability_checks' => self::$capability_checks,
            'nonce_checks'      => self::$nonce_checks,
            'sql_queries'       => self::$sql_queries,
            'db_last_error'     => substr( $db_last_error, 0, 1000 ),
            'mutations'         => self::$mutations,
            'auth_events'       => self::$auth_events,
            'outbound_http'     => self::$outbound_http,
            'redirects'         => self::$redirects,
            'emails'            => self::$emails,
            'php_errors'        => self::$php_errors,
            'fatal_error'       => $fatal,
        );

        $runtime_dir = rtrim( WP_CONTENT_DIR, '/\\' ) . '/sf-runtime/traces';
        if ( ! is_dir( $runtime_dir ) ) {
            @mkdir( $runtime_dir, 0775, true );
        }

        $target_path = $runtime_dir . '/' . self::$trace_id . '.json';
        $tmp_path    = $target_path . '.' . getmypid() . '.tmp';
        $encoded     = function_exists( 'wp_json_encode' )
            ? wp_json_encode( $trace, JSON_UNESCAPED_SLASHES )
            : json_encode( $trace, JSON_UNESCAPED_SLASHES );

        if ( is_string( $encoded ) && @file_put_contents( $tmp_path, $encoded ) !== false ) {
            @rename( $tmp_path, $target_path );
        }
    }
}

SF_Telemetry_Sensor::boot();

/**
 * Pluggable wrapper around `wp_verify_nonce` registered ONLY during authenticated lab traces
 * so even empty-nonce calls whose false return values are ignored by buggy plugins are recorded.
 */
if ( SF_Telemetry_Sensor::is_active() && ! function_exists( 'wp_verify_nonce' ) ) {
    /**
     *Exact WordPress 6.x compatible `wp_verify_nonce` with white-box telemetry recording.
     *
     * @param string     $nonce  Nonce value passed by caller.
     * @param string|int $action Action context.
     * @return int|false 1 if <=12h, 2 if 12-24h, false if invalid.
     */
    function wp_verify_nonce( $nonce, $action = -1 ) {
        $nonce_str     = (string) $nonce;
        $action_str    = (string) $action;
        $nonce_present = ( $nonce_str !== '' );

        if ( ! $nonce_present ) {
            SF_Telemetry_Sensor::record_nonce_check( 'wp_verify_nonce', $action_str, false, false );
            return false;
        }

        $user = wp_get_current_user();
        $uid  = (int) $user->ID;
        if ( ! $uid ) {
            $uid = apply_filters( 'nonce_user_logged_out', $uid, $action );
        }

        $token = wp_get_session_token();
        $i     = wp_nonce_tick( $action );

        // Nonce generated 0-12 hours ago
        $expected = substr( wp_hash( $i . '|' . $action . '|' . $uid . '|' . $token, 'nonce' ), -12, 10 );
        if ( hash_equals( $expected, $nonce_str ) ) {
            SF_Telemetry_Sensor::record_nonce_check( 'wp_verify_nonce', $action_str, true, 1 );
            return 1;
        }

        // Nonce generated 12-24 hours ago
        $expected_prev = substr( wp_hash( ( $i - 1 ) . '|' . $action . '|' . $uid . '|' . $token, 'nonce' ), -12, 10 );
        if ( hash_equals( $expected_prev, $nonce_str ) ) {
            SF_Telemetry_Sensor::record_nonce_check( 'wp_verify_nonce', $action_str, true, 2 );
            return 2;
        }

        do_action( 'wp_verify_nonce_failed', $nonce_str, $action, $user, $token );
        SF_Telemetry_Sensor::record_nonce_check( 'wp_verify_nonce', $action_str, true, false );
        return false;
    }
}
