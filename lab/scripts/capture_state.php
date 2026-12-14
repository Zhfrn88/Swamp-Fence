<?php
/**
 * Authoritative WordPress Database & Filesystem State Snapshot Exporter.
 *
 * Invoked inside sf-lab-wp via:
 *   wp --path=/var/www/html --allow-root eval-file /sf-scripts/capture_state.php
 *
 * Produces deterministic JSON excluding volatile WordPress transients and cron locks.
 */

if ( ! defined( 'ABSPATH' ) ) {
    fwrite( STDERR, "Must run inside WP-CLI eval-file context.\n" );
    exit( 1 );
}

global $wpdb;

$privileged_caps = array(
    'manage_options',
    'edit_users',
    'create_users',
    'delete_users',
    'promote_users',
    'activate_plugins',
    'edit_plugins',
    'install_plugins',
    'unfiltered_html',
    'upload_files',
    'edit_others_posts',
    'delete_others_posts',
    'publish_posts',
);

// 1. Users & effective privileged capabilities
$raw_users = get_users( array( 'orderby' => 'ID', 'order' => 'ASC' ) );
$users_out = array();
foreach ( $raw_users as $u ) {
    $active_priv_caps = array();
    foreach ( $privileged_caps as $cap ) {
        if ( user_can( $u, $cap ) ) {
            $active_priv_caps[] = $cap;
        }
    }
    $roles = array_values( is_array( $u->roles ) ? $u->roles : array() );
    sort( $roles );
    $users_out[ (string) $u->ID ] = array(
        'id'              => (int) $u->ID,
        'login'           => (string) $u->user_login,
        'email'           => (string) $u->user_email,
        'pass_hash_sha256'=> hash( 'sha256', (string) $u->user_pass ),
        'roles'           => $roles,
        'privileged_caps' => $active_priv_caps,
    );
}

// 2. Non-transient wp_options digests + watched security-critical options
$watched_option_keys = array(
    'siteurl',
    'home',
    'users_can_register',
    'default_role',
    'admin_email',
    'active_plugins',
    'template',
    'stylesheet',
    'sf_canary_option',
);

$watched_options = array();
foreach ( $watched_option_keys as $k ) {
    $val = get_option( $k, null );
    $watched_options[ $k ] = $val;
}

$opt_rows = $wpdb->get_results(
    "SELECT option_name, option_value
     FROM {$wpdb->options}
     WHERE option_name NOT LIKE '\\_transient\\_%'
       AND option_name NOT LIKE '\\_site\\_transient\\_%'
       AND option_name NOT LIKE 'wp\\_user\\_roles%'
       AND option_name NOT IN ('cron', 'rewrite_rules', 'auto_updater.lock')
     ORDER BY option_name ASC",
    ARRAY_A
);

$option_digests = array();
if ( is_array( $opt_rows ) ) {
    foreach ( $opt_rows as $row ) {
        $name = (string) $row['option_name'];
        $val  = (string) $row['option_value'];
        $option_digests[ $name ] = array(
            'sha256'  => hash( 'sha256', $val ),
            'preview' => substr( $val, 0, 160 ),
        );
    }
}

// 3. Non-revision, non-auto-draft posts + postmeta digest
$post_rows = $wpdb->get_results(
    "SELECT ID, post_author, post_type, post_status, post_name, post_title, post_content
     FROM {$wpdb->posts}
     WHERE post_type NOT IN ('revision', 'nav_menu_item', 'wp_global_styles')
       AND post_status != 'auto-draft'
     ORDER BY ID ASC",
    ARRAY_A
);

$posts_out = array();
if ( is_array( $post_rows ) ) {
    foreach ( $post_rows as $p ) {
        $pid = (int) $p['ID'];
        $meta_rows = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT meta_key, meta_value FROM {$wpdb->postmeta} WHERE post_id = %d AND meta_key NOT LIKE '\\_edit\\_%' ORDER BY meta_key ASC, meta_id ASC",
                $pid
            ),
            ARRAY_A
        );
        $meta_canonical = wp_json_encode( is_array( $meta_rows ) ? $meta_rows : array() );
        $posts_out[ (string) $pid ] = array(
            'id'             => $pid,
            'author'         => (int) $p['post_author'],
            'type'           => (string) $p['post_type'],
            'status'         => (string) $p['post_status'],
            'slug'           => (string) $p['post_name'],
            'title'          => (string) $p['post_title'],
            'content_sha256' => hash( 'sha256', (string) $p['post_content'] ),
            'meta_sha256'    => hash( 'sha256', (string) $meta_canonical ),
        );
    }
}

// 4. Filesystem inventory: uploads + executable files under wp-content
$wp_content = rtrim( WP_CONTENT_DIR, '/\\' );
$uploads_dir = $wp_content . '/uploads';
$uploads_files = array();

if ( is_dir( $uploads_dir ) ) {
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator( $uploads_dir, FilesystemIterator::SKIP_DOTS )
    );
    foreach ( $it as $fi ) {
        if ( $fi->isFile() ) {
            $full = str_replace( '\\', '/', $fi->getPathname() );
            $rel  = ltrim( substr( $full, strlen( $uploads_dir ) ), '/' );
            $uploads_files[ $rel ] = array(
                'size'   => (int) $fi->getSize(),
                'sha256' => hash_file( 'sha256', $full ),
            );
        }
    }
    ksort( $uploads_files );
}

$exec_extensions = array( 'php', 'phtml', 'php5', 'php7', 'php8', 'phar', 'htaccess', 'ini' );
$wp_content_exec = array();

if ( is_dir( $wp_content ) ) {
    $dir_it = new RecursiveDirectoryIterator( $wp_content, FilesystemIterator::SKIP_DOTS );
    $filter = new RecursiveCallbackFilterIterator(
        $dir_it,
        function ( $current ) use ( $wp_content ) {
            $path = str_replace( '\\', '/', $current->getPathname() );
            if ( strpos( $path, $wp_content . '/sf-runtime' ) === 0 ) {
                return false;
            }
            if ( strpos( $path, $wp_content . '/mu-plugins' ) === 0 ) {
                return false;
            }
            return true;
        }
    );
    $it2 = new RecursiveIteratorIterator( $filter );
    foreach ( $it2 as $fi ) {
        if ( ! $fi->isFile() ) {
            continue;
        }
        $full = str_replace( '\\', '/', $fi->getPathname() );
        $base = strtolower( $fi->getFilename() );
        $ext  = strtolower( pathinfo( $base, PATHINFO_EXTENSION ) );
        $is_dot_exec = in_array( $base, array( '.htaccess', '.user.ini' ), true );
        if ( $is_dot_exec || in_array( $ext, $exec_extensions, true ) ) {
            $rel = ltrim( substr( $full, strlen( $wp_content ) ), '/' );
            $wp_content_exec[ $rel ] = array(
                'size'   => (int) $fi->getSize(),
                'sha256' => hash_file( 'sha256', $full ),
            );
        }
    }
    ksort( $wp_content_exec );
}

$payload = array(
    'captured_at'   => gmdate( 'c' ),
    'users'         => $users_out,
    'options'       => array(
        'watched' => $watched_options,
        'digests' => $option_digests,
    ),
    'posts'         => $posts_out,
    'custom_tables' => array(),
    'files'         => array(
        'uploads'         => $uploads_files,
        'wp_content_exec' => $wp_content_exec,
    ),
);

// 5. Custom plugin SQL tables (captures unauthorized mutations on custom LMS/WooCommerce/Membership/ACL tables!)
$core_tables = array(
    $wpdb->users,
    $wpdb->usermeta,
    $wpdb->posts,
    $wpdb->postmeta,
    $wpdb->options,
    $wpdb->comments,
    $wpdb->commentmeta,
    $wpdb->terms,
    $wpdb->term_taxonomy,
    $wpdb->term_relationships,
    $wpdb->termmeta,
    $wpdb->links,
);
$all_tables = $wpdb->get_col( 'SHOW TABLES' );
$custom_digests = array();
if ( is_array( $all_tables ) ) {
    sort( $all_tables );
    foreach ( $all_tables as $tbl_name ) {
        if ( in_array( $tbl_name, $core_tables, true ) ) {
            continue;
        }
        $safe_tbl = str_replace( '`', '``', (string) $tbl_name );
        $rows = $wpdb->get_results( "SELECT * FROM `{$safe_tbl}` LIMIT 2000", ARRAY_A );
        $row_cnt = is_array( $rows ) ? count( $rows ) : 0;
        $custom_digests[ (string) $tbl_name ] = array(
            'row_count' => $row_cnt,
            'sha256'    => hash( 'sha256', (string) wp_json_encode( is_array( $rows ) ? $rows : array() ) ),
        );
    }
}
$payload['custom_tables'] = $custom_digests;

echo wp_json_encode( $payload, JSON_UNESCAPED_SLASHES );
