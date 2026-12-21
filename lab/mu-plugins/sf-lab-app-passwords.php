<?php
/**
 * Plugin Name: SF Lab Application Passwords
 * Description: WordPress only offers application passwords over HTTPS (or a local environment); the Swamp Fence lab is HTTP-only loopback. This fixture makes them available so AI-connection flows behave exactly as they do on a real HTTPS WordPress site.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

add_filter( 'wp_is_application_passwords_available', '__return_true' );
