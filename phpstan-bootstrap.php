<?php
/**
 * PHPStan bootstrap.
 *
 * WordPress defines the cookie-name constants at runtime in
 * wp_initial_constants() via define(). Neither the WordPress stubs nor the
 * phpstan-wordpress extension expose them to static analysis, and listing them
 * in dynamicConstantNames does not satisfy the "constant not found" check, so
 * they are declared here with core's name prefixes. Only the definitions matter
 * to static analysis; the test suite supplies the real values at runtime.
 */

define( 'AUTH_COOKIE', 'wordpress_' );
define( 'SECURE_AUTH_COOKIE', 'wordpress_sec_' );
define( 'LOGGED_IN_COOKIE', 'wordpress_logged_in_' );
