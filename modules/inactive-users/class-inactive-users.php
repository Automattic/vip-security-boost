<?php
namespace Automattic\VIP\Security\InactiveUsers;

use Automattic\VIP\Utils\Context;
use Automattic\VIP\Security\Utils\Logger;
use Automattic\VIP\Security\Utils\Configs;
use Automattic\VIP\Security\Utils\Capability_Utils;
use Automattic\VIP\Security\Utils\Users_Query_Utils;
use Automattic\Jetpack\Connection\SSO\Helpers as Jetpack_SSO_Helpers;

class Inactive_Users {
	protected static $considered_inactive_after_days;
	protected static $elevated_roles;
	protected static $elevated_capabilities;
	protected static $mode;
	public static $release_date;

	const LOG_FEATURE_NAME = 'sb_inactive_users';

	const LAST_SEEN_META_KEY                               = 'wpvip_last_seen';
	const LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY = 'wpvip_last_seen_ignore_inactivity_check_until';
	const LAST_SEEN_CACHE_GROUP                            = 'wpvip_last_seen';
	const LAST_SEEN_UPDATE_USER_META_CACHE_TTL             = MINUTE_IN_SECONDS * 5; // Store last seen once every five minute to avoid too many write DB operations
	const BLOCKED_USERS_CACHE_KEY                          = 'wpvip_blocked_users_';
	const BLOCKED_USERS_CACHE_TTL                          = MINUTE_IN_SECONDS * 5;
	const INACTIVE_USERS_COUNT_CACHE_KEY                   = 'wpvip_inactive_users_count_';
	const INACTIVE_USERS_COUNT_CACHE_TTL                   = MINUTE_IN_SECONDS * 5;
	const LAST_SEEN_RELEASE_DATE_TIMESTAMP_OPTION_KEY      = 'wpvip_last_seen_release_date_timestamp';

	/**
	 * May store inactive account authentication error for application passwords to be used later in rest_authentication_errors
	 *
	 * @var \WP_Error|null
	 */
	private static $application_password_authentication_error;

	/**
	 * User IDs whose application password inactivity check is in progress. Keyed by user ID
	 * because a nested check can be for a different user.
	 *
	 * @var array<int, bool>
	 */
	private static $checking_application_password_auth = [];

	/**
	 * Inactive user IDs whose blocked authentication was already logged in this request.
	 *
	 * @var array<int, bool>
	 */
	private static $logged_blocked_user_ids = [];

	/**
	 * Inactive user IDs denied in the request while being resolved as the current user, see
	 * maybe_block_inactive_resolved_user(), or while being set as the current user, see
	 * maybe_block_inactive_current_user(). A denial stands for the rest of the request: it is
	 * applied again whenever the account is set as the current user, and limits the Jetpack
	 * XML-RPC methods of the account's user token, whatever an inactivity check made later
	 * returns.
	 *
	 * @var array<int, bool>
	 */
	private static $inactive_denied_user_ids = [];

	/**
	 * Jetpack's own jetpack.userDisconnect method, see keep_jetpack_user_disconnect_working().
	 *
	 * @var callable|null
	 */
	private static $jetpack_user_disconnect_method;

	/**
	 * The Jetpack XML-RPC methods an inactive account's user token may call.
	 *
	 * WordPress.com needs jetpack.userDisconnect to unlink the account; no other method should act
	 * for an inactive account, whatever the request's arguments name.
	 */
	private const INACTIVE_JETPACK_XMLRPC_METHODS = array( 'jetpack.userDisconnect' => true );

	/**
	 * The inactive account whose Jetpack user token authenticated the current XML-RPC request,
	 * see restrict_jetpack_xmlrpc_methods_for_inactive_user().
	 *
	 * @var int|null
	 */
	private static $inactive_jetpack_xmlrpc_user_id;

	public static function init() {
		$inactive_user_configs = Configs::get_module_configs( 'inactive-users' );

		self::$mode                           = $inactive_user_configs['mode'] ?? 'REPORT';
		self::$considered_inactive_after_days = $inactive_user_configs['considered_inactive_after_days'] ?? 90;
		self::$elevated_roles                 = $inactive_user_configs['roles'] ?? [ 'administrator' ];
		self::$elevated_capabilities          = $inactive_user_configs['capabilities'] ?? [];

		// Use a global cache group since users are shared among network sites.
		wp_cache_add_global_groups( array( self::LAST_SEEN_CACHE_GROUP ) );

		add_action( 'set_current_user', [ __CLASS__, 'record_activity' ], 30 );

		if ( self::is_block_action_enabled() ) {
			// Establish the grace period before authentication can deny users without activity metadata.
			self::register_release_date();
		} else {
			add_action( 'admin_init', [ __CLASS__, 'register_release_date' ] );
		}

		self::$release_date = get_option( self::LAST_SEEN_RELEASE_DATE_TIMESTAMP_OPTION_KEY );

		add_action( 'admin_init', [ __CLASS__, 'maybe_fix_found_users_query' ] );

		// skipping inactivity checks for new users
		if ( is_multisite() ) {
			add_action( 'add_user_to_blog', [ __CLASS__, 'maybe_skip_inactivity_check_for_new_user' ] );
		}
		add_action( 'user_register', [ __CLASS__, 'maybe_skip_inactivity_check_for_new_user' ] );

		add_action( 'vip_support_user_added', function ( $user_id ) {
			$ignore_inactivity_check_until = strtotime( '+2 hours' );

			self::ignore_inactivity_check_for_user( $user_id, $ignore_inactivity_check_until );
		} );

		if ( in_array( self::$mode, array( 'REPORT', 'BLOCK' ), true ) ) {
			add_filter( 'wpmu_users_columns', [ __CLASS__, 'add_last_seen_column_head' ] );
			add_filter( 'manage_users_columns', [ __CLASS__, 'add_last_seen_column_head' ] );
			add_filter( 'manage_users_custom_column', [ __CLASS__, 'add_last_seen_column_date' ], 10, 3 );

			add_filter( 'manage_users_sortable_columns', [ __CLASS__, 'add_last_seen_sortable_column' ] );
			add_filter( 'manage_users-network_sortable_columns', [ __CLASS__, 'add_last_seen_sortable_column' ] );
			add_filter( 'users_list_table_query_args', [ __CLASS__, 'last_seen_order_by_query_args' ] );

			// Add badges to username display by modifying the list table items
			add_action( 'admin_head-users.php', [ __CLASS__, 'modify_users_list_table_items' ] );
			add_action( 'admin_head-users.php', [ __CLASS__, 'add_username_badge_styles' ] );
			add_action( 'admin_head-users-network.php', [ __CLASS__, 'modify_users_list_table_items' ] );
			add_action( 'admin_head-users-network.php', [ __CLASS__, 'add_username_badge_styles' ] );
		}

		if ( self::is_block_action_enabled() ) {
			// After the cookie fallback wp_signon() adds at 30: with empty credentials, wp-login.php lets a valid
			// cookie sign its account in, and a new session is created before any current user is set. Before
			// Two-Factor, so that its first step does not open a challenge for an inactive account either.
			add_filter( 'authenticate', [ __CLASS__, 'maybe_block_inactive_user_on_authenticate' ], 31, 3 );
			add_filter( 'determine_current_user', [ __CLASS__, 'maybe_block_inactive_resolved_user' ], PHP_INT_MAX );
			add_action( 'set_current_user', [ __CLASS__, 'maybe_block_inactive_current_user' ], PHP_INT_MIN );
			add_action( 'jetpack_sso_handle_login', [ __CLASS__, 'block_jetpack_sso_login_of_inactive_user' ], PHP_INT_MIN );
			add_filter( 'jetpack_xmlrpc_methods', [ __CLASS__, 'keep_jetpack_user_disconnect_working' ], 20 );
			add_filter( 'jetpack_xmlrpc_methods', [ __CLASS__, 'restrict_jetpack_xmlrpc_methods_for_inactive_user' ], 21, 3 );
			add_filter( 'jetpack_xmlrpc_unauthenticated_methods', [ __CLASS__, 'restrict_jetpack_unauthenticated_xmlrpc_methods_for_inactive_user' ], PHP_INT_MAX, 3 );
			add_filter( 'wp_is_application_passwords_available_for_user', [ __CLASS__, 'maybe_block_inactive_user_on_app_password_auth' ], PHP_INT_MAX, 2 );
			add_filter( 'rest_authentication_errors', [ __CLASS__, 'maybe_return_error_on_rest_auth' ], PHP_INT_MAX, 1 );

			add_filter( 'views_users', [ __CLASS__, 'add_blocked_users_filter' ] );
			add_filter( 'views_users-network', [ __CLASS__, 'add_blocked_users_filter' ] );
			add_filter( 'users_list_table_query_args', [ __CLASS__, 'last_seen_blocked_users_filter_query_args' ] );

			add_action( 'admin_init', [ __CLASS__, 'last_seen_unblock_action' ] );
		}

		// TODO - Fix performance issues with network-wide queries
		// Add SDS hook
		// add_filter( 'vip_site_details_index_security_boost_data', [ __CLASS__, 'add_inactive_users_count_to_sds_payload' ] );
	}

	public static function maybe_fix_found_users_query() {
	// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( ! is_admin() || ! isset( $_GET['last_seen_filter'] ) || 'blocked' !== $_GET['last_seen_filter'] ) {
			// Not in admin or not filtering for blocked users, nothing to do
			return;
		}

		add_filter( 'found_users_query', [ Users_Query_Utils::class, 'fix_found_users_query' ], 10, 2 );
	}

	public static function add_inactive_users_count_to_sds_payload( $data ) {
		// Start timer to measure query time
		$timer = microtime( true );

		// Get number of inactive users for current blog
		$inactive_users_count = self::get_inactive_users_count();

		// Add inactive users count for the current blog to the SDS payload
		$data['inactive_users_count'] = $inactive_users_count;

		if ( is_multisite() ) {
			// Get number of inactive users for all blogs (network-wide with blog_id = 0)
			$inactive_users_count_all_blogs = self::get_inactive_users_count( 0 );

			// Add network-wide inactive users count to the SDS payload
			$data['inactive_users_count_all_blogs'] = $inactive_users_count_all_blogs;
		}

		// Stop timer
		$timer = microtime( true ) - $timer;

		// Register query time metric
		do_action( 'vip_security_inactive_users_query_time', $timer );

		return $data;
	}

	public static function record_activity() {
		$user_id = get_current_user_id();

		if ( ! $user_id ) {
			return;
		}

		if ( wp_cache_get( $user_id, self::LAST_SEEN_CACHE_GROUP ) ) {
			// Last seen meta was checked recently
			return;
		}

		if ( self::is_block_action_enabled() && self::is_considered_inactive( $user_id ) ) {
			// User needs to be unblocked first.
			return;
		}

	// phpcs:ignore WordPressVIPMinimum.Performance.LowExpiryCacheTime.CacheTimeUndetermined
		if ( wp_cache_add( $user_id, true, self::LAST_SEEN_CACHE_GROUP, self::LAST_SEEN_UPDATE_USER_META_CACHE_TTL ) ) {
			update_user_meta( $user_id, self::LAST_SEEN_META_KEY, time() );
		}
	}

	/**
	 * Block inactive users on authenticate, active only when BLOCK mode is enabled
	 */
	public static function maybe_block_inactive_user_on_authenticate( $user, $username = null, $password = null ) {
		if ( is_wp_error( $user ) ) {
			// checking if we have an application password error and if so add an error filter.
			if ( Context::is_xmlrpc_api() && is_wp_error( self::$application_password_authentication_error ) ) {
				add_filter('xmlrpc_login_error', function () {
					return new \IXR_Error( 403, __( 'Your account has been flagged as inactive. Please contact your site Administrator.', 'wpvip' ) );
				});
			}
			return $user;
		}

		// If user is not a WP_User instance, return it to avoid null reference errors below
		if ( ! $user instanceof \WP_User ) {
			return $user;
		}

		if ( $user->ID && self::is_inactive_when_current( $user ) ) {
			self::log_blocked_authentication( $user, 'User ' . $user->user_login . ' is flagged as inactive, login was blocked.' );

			self::$inactive_denied_user_ids[ $user->ID ] = true;

			if ( Context::is_xmlrpc_api() ) {
				add_filter('xmlrpc_login_error', function () {
					return new \IXR_Error( 403, __( 'Your account has been flagged as inactive. Please contact your site Administrator.', 'wpvip' ) );
				});
			}

			// Core skips wp_login_failed for empty_username. A cookie fallback is not a password attempt.
			$error_code = '' === $username && '' === $password ? 'empty_username' : 'inactive_account';

			return new \WP_Error( $error_code, __( '<strong>Error</strong>: Your account has been flagged as inactive. Please contact your site Administrator.', 'wpvip' ) );
		}

		return $user;
	}

	/**
	 * Mark an inactive account for denial once WordPress has resolved the request user.
	 *
	 * WordPress reports only the resolved user ID, not the credential that produced it. Even a
	 * cookie validated during the resolution does not prove that the cookie authenticated the
	 * request, because an independent authenticator may resolve the same account. The session
	 * behind an inactive cookie is therefore not revoked: the account is rejected on every
	 * request while it is inactive, and the cookie may work again once the account is eligible.
	 *
	 * The resolved user ID is passed on unchanged so that the remaining determine_current_user
	 * callbacks see the account WordPress resolved. Returning false would tell a later callback
	 * that nothing was resolved and let it sign in another account with another credential. The
	 * inactive account is signed out when WordPress sets it as the current user, see
	 * maybe_block_inactive_current_user(), which applies the denial made here even if a new
	 * inactivity check would then pass.
	 *
	 * @param int|false $user_id The user ID resolved by WordPress, or false.
	 * @return int|false The resolved user ID, unchanged.
	 */
	public static function maybe_block_inactive_resolved_user( $user_id ) {
		if ( ! $user_id || ! self::is_block_action_enabled() ) {
			return $user_id;
		}

		$user = new \WP_User( $user_id );

		if ( ! self::is_inactive_when_current( $user ) ) {
			return $user_id;
		}

		self::log_blocked_authentication( $user );

		self::$inactive_denied_user_ids[ $user->ID ] = true;

		// Core records the application password before the user is resolved. Without an error
		// here, REST would treat this as an authenticated application password request made by no user.
		if ( rest_get_authenticated_app_password() ) {
			self::$application_password_authentication_error = self::inactive_account_authentication_error();
		}

		return $user_id;
	}

	/**
	 * Whether an account is considered inactive when it acts as the current user.
	 *
	 * Whether an account is elevated is decided by its capabilities, and capability filters may
	 * read the current user. The account is exposed as current for the duration of the check only,
	 * without firing set_current_user or setting up the account's globals.
	 *
	 * @param \WP_User $user The account to check.
	 * @return bool Whether the account is considered inactive.
	 */
	private static function is_inactive_when_current( \WP_User $user ): bool {
		global $current_user;
		$previous_user = $current_user;
		$current_user  = $user; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Provide the candidate to capability filters without publishing it.

		try {
			return self::is_considered_inactive( $user->ID );
		} finally {
			$current_user = $previous_user; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Restore the current user before returning to WordPress.
		}
	}

	/**
	 * Reject an inactive account when WordPress makes it the current user in a web request.
	 *
	 * WP-CLI and cron also use this action to switch to a local identity for background work.
	 * Do not treat those switches as logins, but still enforce a denial already made by an authenticator.
	 *
	 * The resolved-user filter leaves the inactive account in place for the remaining
	 * determine_current_user callbacks, and logins that set the current user directly, without
	 * resolving a request user first, such as the Jetpack SSO callback, never pass that filter.
	 * Both end in set_current_user, so the account is dropped there and left signed out. The
	 * session token is not revoked; see maybe_block_inactive_resolved_user() for why.
	 *
	 * The callback runs before the other observers of the action, so that none of them acts on
	 * the inactive identity; the same action continues with user 0.
	 *
	 * An account denied while the request user was resolved stays denied for the rest of the
	 * request. The inactivity of an account depends on filters that read the request, and the
	 * account state itself may change while the request runs; neither should let an account that
	 * was denied as inactive be set as the current user moments later. A denial made here stands
	 * in the same way.
	 */
	public static function maybe_block_inactive_current_user() {
		$user = wp_get_current_user();

		if ( ! self::is_block_action_enabled() || ! $user->exists() ) {
			return;
		}

		$denied_earlier = isset( self::$inactive_denied_user_ids[ $user->ID ] );

		if ( ! $denied_earlier && ( ( defined( 'WP_CLI' ) && WP_CLI ) || wp_doing_cron() ) ) {
			return;
		}

		if ( ! $denied_earlier && ! self::is_considered_inactive( $user->ID ) ) {
			return;
		}

		self::log_blocked_authentication( $user );

		self::$inactive_denied_user_ids[ $user->ID ] = true;

		// Core records the application password before the request user is resolved, and the
		// account may become inactive between that resolution and its assignment; see
		// maybe_block_inactive_resolved_user().
		if ( rest_get_authenticated_app_password() ) {
			self::$application_password_authentication_error = self::inactive_account_authentication_error();
		}

		// Reset the same state as wp_set_current_user() without dispatching this action again.
		$GLOBALS['current_user'] = new \WP_User( 0 ); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Avoid re-entering set_current_user.
		setup_userdata( 0 );
	}

	/**
	 * Log a blocked authentication once per inactive account and request.
	 *
	 * One request may resolve the same inactive account more than once, for example when REST
	 * authentication and the resolved-user filter both run.
	 *
	 * The logger reads the current user to attribute the entry. The account is current for the
	 * duration of the log call only, without firing set_current_user: left to resolve the user
	 * itself, the logger would run the authenticators again, in the middle of one of them, and
	 * attribute the entry to whoever they resolved.
	 *
	 * @param \WP_User $user    The inactive account.
	 * @param string   $message The entry to log. The password login has its own wording, which
	 *                          searches for blocked logins rely on.
	 */
	private static function log_blocked_authentication( \WP_User $user, ?string $message = null ) {
		if ( null === $message ) {
			$message = 'User ' . $user->user_login . ' is flagged as inactive, authentication was blocked.';
		}

		if ( isset( self::$logged_blocked_user_ids[ $user->ID ] ) ) {
			return;
		}

		self::$logged_blocked_user_ids[ $user->ID ] = true;

		global $current_user;

		$previous_user = $current_user;
		$current_user  = $user; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Attribute the log entry to the inactive account; see above.

		try {
			Logger::info( self::LOG_FEATURE_NAME, $message );
		} finally {
			$current_user = $previous_user; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Restore the current user once the entry is logged.
		}
	}

	/**
	 * Reject the Jetpack SSO login of an inactive account before it signs the account in.
	 *
	 * The SSO callback acts on the account this action passes, then sets the auth cookie, fires
	 * wp_login and issues a JSON API authorization token before it sets the current user. The
	 * current-user guard alone comes after all of that; the artifacts stay unusable while the
	 * account is inactive, but they should not be created at all. The callback runs before the
	 * other observers of the action, so that none of them acts on the inactive identity either.
	 *
	 * An account already denied in this request stays denied, as the current-user guard and the
	 * XML-RPC method restriction keep an earlier denial; the inactivity was decided then.
	 *
	 * @param \WP_User|false|null $user The local account SSO is about to sign in, when it found one.
	 */
	public static function block_jetpack_sso_login_of_inactive_user( $user ) {
		if ( ! $user instanceof \WP_User || ! $user->exists() || ! self::is_block_action_enabled() ) {
			return;
		}

		$denied_earlier = isset( self::$inactive_denied_user_ids[ $user->ID ] );

		if ( ! $denied_earlier && ! self::is_inactive_when_current( $user ) ) {
			return;
		}

		self::log_blocked_authentication( $user );

		self::$inactive_denied_user_ids[ $user->ID ] = true;

		wp_die(
			wp_kses( __( '<strong>Error</strong>: Your account has been flagged as inactive. Please contact your site Administrator.', 'wpvip' ), array( 'strong' => array() ) ),
			'',
			array( 'response' => 403 )
		);
	}

	/**
	 * Keep Jetpack's XML-RPC user disconnect working for inactive accounts.
	 *
	 * WordPress.com calls jetpack.userDisconnect with the WordPress.com user ID of the account
	 * to unlink. Jetpack's method sets that account as the current user and acts on what
	 * wp_set_current_user() returns, so the current-user guard would turn an inactive account
	 * into user 0 and nothing would be disconnected. IXR_Server cannot dispatch a closure, so
	 * the method is replaced with a public static method, see disconnect_jetpack_user().
	 *
	 * @param array<string, callable> $methods The Jetpack XML-RPC methods.
	 * @return array<string, callable>
	 */
	public static function keep_jetpack_user_disconnect_working( $methods ) {
		if ( isset( $methods['jetpack.userDisconnect'] ) ) {
			self::$jetpack_user_disconnect_method = $methods['jetpack.userDisconnect'];

			$methods['jetpack.userDisconnect'] = array( __CLASS__, 'disconnect_jetpack_user' );
		}

		return $methods;
	}

	/**
	 * Limit the Jetpack XML-RPC methods an inactive account's user token can call to its own disconnect.
	 *
	 * Jetpack authenticates a user token on its own, without the authenticate filters, and keeps
	 * the account it authenticated after the current-user guard signs it out.
	 * jetpack.updateAttachmentParent and jetpack.testAPIUserCode act on the request's arguments
	 * rather than on the current user, so the guard alone does not stop them. Every authenticated
	 * method is removed for an inactive account except jetpack.userDisconnect, which
	 * WordPress.com needs to unlink the account; disconnect_jetpack_user() limits that method to
	 * the authenticated account itself.
	 *
	 * Jetpack sets the account of the token as the current user before building the method
	 * list, so the current-user guard may have signed it out already. An account denied earlier
	 * in the request is limited here as well, whatever a new inactivity check returns: the
	 * denial stands for the rest of the request, see maybe_block_inactive_current_user().
	 *
	 * @param array<string, callable> $methods       The Jetpack XML-RPC methods.
	 * @param array<string, callable> $core_methods  The WordPress XML-RPC methods; not limited here.
	 * @param \WP_User|false          $user          The account Jetpack's user token authenticated.
	 * @return array<string, callable>
	 */
	public static function restrict_jetpack_xmlrpc_methods_for_inactive_user( $methods, $core_methods, $user ) {
		if ( ! $user instanceof \WP_User || ! $user->exists() || ! self::is_block_action_enabled() ) {
			return $methods;
		}

		$denied_earlier = isset( self::$inactive_denied_user_ids[ $user->ID ] );

		if ( ! $denied_earlier && ! self::is_inactive_when_current( $user ) ) {
			return $methods;
		}

		self::log_blocked_authentication( $user );

		self::$inactive_jetpack_xmlrpc_user_id = $user->ID;

		return array_intersect_key( $methods, self::INACTIVE_JETPACK_XMLRPC_METHODS );
	}

	/**
	 * Apply the same limit to the methods Jetpack adds to every XML-RPC request.
	 *
	 * Jetpack adds its unauthenticated methods, among them jetpack.disconnectBlog, after the
	 * filter above has run and whatever authenticated the request, so the account's user token
	 * would reach them unless the limit is applied again. The account was found inactive by the
	 * filter above in the same request; the two filters receive the same authenticated account.
	 *
	 * @param array<string, callable> $methods       The Jetpack XML-RPC methods.
	 * @param array<string, callable> $core_methods  The WordPress XML-RPC methods; not limited here.
	 * @param \WP_User|false          $user          The account Jetpack's user token authenticated, if any.
	 * @return array<string, callable>
	 */
	public static function restrict_jetpack_unauthenticated_xmlrpc_methods_for_inactive_user( $methods, $core_methods, $user ) {
		if ( ! $user instanceof \WP_User || $user->ID !== self::$inactive_jetpack_xmlrpc_user_id ) {
			return $methods;
		}

		return array_intersect_key( $methods, self::INACTIVE_JETPACK_XMLRPC_METHODS );
	}

	/**
	 * Jetpack's jetpack.userDisconnect, which also reaches inactive accounts.
	 *
	 * IXR_Server passes the method's arguments as one array, or as the single argument when the
	 * request has exactly one, which is how this method receives them. The disconnect is left to
	 * Jetpack's method, except in two cases:
	 *
	 * - The account to disconnect is inactive. Jetpack's method looks the WordPress.com user ID
	 *   up again, sets the account it finds as the current user and acts on what
	 *   wp_set_current_user() returns, which the current-user guard would turn into user 0. The
	 *   account linked to the ID here is disconnected directly instead, see
	 *   disconnect_inactive_jetpack_account(); nothing is made the current user.
	 * - The request was authenticated with the user token of an inactive account, which is only
	 *   allowed to disconnect itself, see restrict_jetpack_xmlrpc_methods_for_inactive_user(). The
	 *   account is resolved here first; an argument Jetpack's method would resolve differently,
	 *   or to another account, is refused before Jetpack sees it. The account resolved here is the
	 *   one disconnected, whether or not it is still found inactive: the inactivity was decided
	 *   when the token was limited to this method, and Jetpack's method would look the WordPress.com
	 *   user ID up again, which a relink in between could turn into another account.
	 *
	 * @param mixed $args The XML-RPC method arguments.
	 * @return mixed Jetpack's result, or an \IXR_Error.
	 */
	public static function disconnect_jetpack_user( $args ) {
		$parameters = is_array( $args ) ? $args : array( $args );

		$target             = isset( $parameters[0] ) ? self::get_user_linked_to_wpcom_account( $parameters[0] ) : null;
		$inactive_caller_id = self::$inactive_jetpack_xmlrpc_user_id;

		if ( null !== $inactive_caller_id && ( null === $target || $inactive_caller_id !== $target->ID ) ) {
			return new \IXR_Error( 403, __( 'Your account has been flagged as inactive. Please contact your site Administrator.', 'wpvip' ) );
		}

		if ( null === $target ) {
			// Jetpack's method answers for an account the site does not know.
			return call_user_func( self::$jetpack_user_disconnect_method, $args );
		}

		if ( null === $inactive_caller_id && ! ( self::is_block_action_enabled() && self::is_inactive_when_current( $target ) ) ) {
			// Jetpack's method answers for an active account.
			return call_user_func( self::$jetpack_user_disconnect_method, $args );
		}

		return self::disconnect_inactive_jetpack_account( $target );
	}

	/**
	 * Disconnect an account from WordPress.com, acting on the account already resolved.
	 *
	 * This is Jetpack's disconnect method for an account, without the lookup by WordPress.com
	 * user ID and without the current-user change: the account is marked so that Jetpack logs it
	 * out, and its connection, which carries the WordPress.com link, is deleted. Acting on the
	 * account resolved by disconnect_jetpack_user() keeps a relink between the two lookups of
	 * Jetpack's method from disconnecting a different account.
	 *
	 * @param \WP_User $account The account to disconnect.
	 * @return true|\IXR_Error
	 */
	private static function disconnect_inactive_jetpack_account( $account ) {
		update_user_meta( $account->ID, 'jetpack_force_logout', '1' );

		if ( false === Jetpack_SSO_Helpers::delete_connection_for_user( $account->ID ) ) {
			return new \IXR_Error( 502, __( 'Could not disconnect your WordPress.com account. Please try again.', 'wpvip' ) );
		}

		return true;
	}

	/**
	 * The first local account linked to a WordPress.com user ID, which is the account Jetpack's
	 * disconnect method acts on.
	 *
	 * A blank ID resolves to no account: WordPress drops an empty meta value from the query, which
	 * would otherwise answer with the first linked account there is.
	 *
	 * @param mixed $wpcom_user_id The WordPress.com user ID named by the request.
	 * @return \WP_User|null
	 */
	private static function get_user_linked_to_wpcom_account( $wpcom_user_id ) {
		if ( ! is_scalar( $wpcom_user_id ) || '' === trim( (string) $wpcom_user_id ) ) {
			return null;
		}

		$users = get_users(
			array(
				'number'     => 1,
				'meta_key'   => 'wpcom_user_id',
				'meta_value' => (string) (int) $wpcom_user_id, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Match Jetpack's integer lookup.
			)
		);

		return $users[0] ?? null;
	}

	/**
	 * Return error on REST authentication, active only when BLOCK mode is enabled
	 *
	 * @param \WP_Error|true|null $status The authentication status from the rest_authentication_errors filter.
	 * @return \WP_Error|true|null
	 */
	public static function maybe_return_error_on_rest_auth( $status ) {
		// The error is for the account whose application password was refused. A later authenticator
		// may have signed in another account, which makes the request that account's: only a request
		// that ended with nobody signed in is reported as the refused account's.
		if ( is_wp_error( self::$application_password_authentication_error ) && 0 === get_current_user_id() ) {
			return self::$application_password_authentication_error;
		}

		// The app password check ran while the current user was still being resolved, so it
		// couldn't see a capability that only a filter grants. The user is resolved by now.
		if ( ! is_wp_error( $status ) && rest_get_authenticated_app_password() && self::is_considered_inactive( get_current_user_id() ) ) {
			return self::inactive_account_authentication_error();
		}

		return $status;
	}

	/**
	 * The 403 returned to REST requests and application password authentication of an inactive account.
	 *
	 * @return \WP_Error
	 */
	private static function inactive_account_authentication_error() {
		return new \WP_Error( 'inactive_account', __( 'Your account has been flagged as inactive. Please contact your site Administrator.', 'wpvip' ), array( 'status' => 403 ) );
	}

	/**
	 * Block inactive users on application password authentication, active only when BLOCK mode is enabled
	 * WARNING: Do not add log2logstash logs here, because this function is hooked into wp_is_application_passwords_available_for_user
	 * which is called on the get_userdata hook and will trigger a loop.
	 * @param bool $available True if application password is available, false otherwise. Active only when BLOCK mode is enabled
	 * @param \WP_User $user The user to check.
	 * @return bool
	 */
	public static function maybe_block_inactive_user_on_app_password_auth( $available, $user ) {
		if ( ! $available || ( $user && ! $user->exists() ) ) {
			return false;
		}

		// Nested call: a check for this user is already running further up the stack. Leave
		// $available untouched and let the outer call decide; it records the 403 if the user
		// is inactive.
		if ( self::is_checking_application_password_auth( $user ) ) {
			return $available;
		}

		// While set, user_has_elevated_permissions() skips user_can(). This filter runs inside
		// determine_current_user, so a map_meta_cap callback that calls wp_get_current_user()
		// would otherwise restart resolution and recurse here until the request runs out of memory.
		self::$checking_application_password_auth[ $user->ID ] = true;

		try {
			if ( self::is_considered_inactive( $user->ID ) ) {
				self::$application_password_authentication_error = self::inactive_account_authentication_error();

				return false;
			}
		} finally {
			unset( self::$checking_application_password_auth[ $user->ID ] );
		}

		return $available;
	}

	/**
	 * Whether the application password inactivity check is already running for a user.
	 *
	 * @param \WP_User|false|null $user The user to check.
	 */
	private static function is_checking_application_password_auth( $user ): bool {
		if ( ! ( $user instanceof \WP_User ) ) {
			return false;
		}

		return ! empty( self::$checking_application_password_auth[ $user->ID ] );
	}

	/**
	 * Render the "Inactive User" / "Blocked: Inactivity" badge in the username
	 * column of the Users list table.
	 *
	 * The badge is injected into the rendered username cell via a small inline
	 * script keyed on the core `#user-{ID}` row id. We deliberately do NOT mutate
	 * the `WP_User` objects in `$wp_list_table->items`: those objects are shared
	 * by reference and are passed to the `user_row_actions` filter (and other
	 * consumers) during row rendering. Appending badge markup to `user_login`
	 * corrupts that value for every such consumer — e.g. Co-Authors Plus reads
	 * `$user_object->user_login` to look up a linked guest author and would no
	 * longer find a match (PLTFRM-2468).
	 */
	public static function modify_users_list_table_items() {
		global $wp_list_table;

		// Make sure we have a list table and it's the users list table
		if ( ! $wp_list_table ) {
			return;
		}

		if ( ! ( $wp_list_table instanceof \WP_Users_List_Table ) && ! ( $wp_list_table instanceof \WP_MS_Users_List_Table ) ) {
			return;
		}

		// Get the items from the list table
		$items = $wp_list_table->items;
		if ( empty( $items ) ) {
			return;
		}

		$badge_class = self::is_block_action_enabled() ? 'blocked' : 'inactive';
		$badge_text  = self::is_block_action_enabled() ?
			__( 'Blocked: Inactivity', 'wpvip' ) :
			__( 'Inactive User', 'wpvip' );

		// Collect the IDs of inactive users to badge. We only need the IDs; the
		// markup is built client-side so the WP_User objects stay pristine.
		$inactive_user_ids = array();
		foreach ( $items as $user ) {
			if ( ! isset( $user->ID ) ) {
				continue;
			}

			if ( self::is_considered_inactive( $user->ID ) ) {
				$inactive_user_ids[] = (int) $user->ID;
			}
		}

		if ( empty( $inactive_user_ids ) ) {
			return;
		}

		self::render_username_badges_script( $inactive_user_ids, $badge_class, $badge_text );
	}

	/**
	 * Print an inline script that appends the inactivity badge to the username
	 * cell of each inactive user's row, without mutating any WP_User object.
	 *
	 * @param int[]  $inactive_user_ids IDs of users that should receive a badge.
	 * @param string $badge_class       Badge modifier class: `inactive` or `blocked`.
	 * @param string $badge_text        Human-readable badge label.
	 */
	protected static function render_username_badges_script( array $inactive_user_ids, $badge_class, $badge_text ) {
		// Harden the JSON so a translated badge string can never break out of the
		// inline <script> (e.g. a `</script>` sequence injected via a translation
		// or the `gettext` filter).
		$payload = wp_json_encode(
			array(
				'ids'   => array_values( $inactive_user_ids ),
				'class' => 'inactive-user-badge inactive-user-badge--' . $badge_class,
				'text'  => $badge_text,
			),
			JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT
		);

		if ( false === $payload ) {
			return;
		}
		?>
		<script type="text/javascript">
		( function () {
			var data = <?php echo $payload; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- wp_json_encode with JSON_HEX_* flags is script-context safe. ?>;

			// Locate a user's row across both the single-site and network Users
			// tables. Single-site rows expose `id="user-{ID}"`; network rows have
			// no row id, so fall back to the row's checkbox (`#blog_{ID}`, present
			// for non-super-admins) and finally to the edit link (`user_id={ID}`).
			function findRow( id ) {
				var row = document.getElementById( 'user-' + id );
				if ( row ) {
					return row;
				}

				var checkbox = document.getElementById( 'blog_' + id );
				if ( checkbox && checkbox.closest ) {
					row = checkbox.closest( 'tr' );
					if ( row ) {
						return row;
					}
				}

				// Match the edit link by the exact `user_id` query value. A bare
				// substring match (`user_id=1`) would also match `user_id=10`, so
				// confirm the captured value equals the target ID.
				var wanted = String( id );
				var links  = document.querySelectorAll( 'a[href*="user_id=' + id + '"]' );
				for ( var i = 0; i < links.length; i++ ) {
					if ( ! links[ i ].closest ) {
						continue;
					}

					var href = links[ i ].getAttribute( 'href' ) || '';
					var re   = /[?&]user_id=(\d+)/g;
					var match;
					while ( ( match = re.exec( href ) ) !== null ) {
						if ( match[ 1 ] === wanted ) {
							return links[ i ].closest( 'tr' );
						}
					}
				}

				return null;
			}

			function addBadges() {
				if ( ! data || ! Array.isArray( data.ids ) ) {
					return;
				}

				data.ids.forEach( function ( id ) {
					var row = findRow( id );
					if ( ! row ) {
						return;
					}

					var cell = row.querySelector( '.column-username' );
					if ( ! cell || cell.querySelector( '.inactive-user-badge' ) ) {
						return;
					}

					var badge = document.createElement( 'span' );
					badge.className = data.class;
					badge.textContent = data.text;

					// Anchor after the username label (the <strong> wrapping the
					// login), falling back to the cell itself.
					var label = cell.querySelector( 'strong' ) || cell;
					var spacer = document.createTextNode( '\u00A0\u00A0' );

					if ( label === cell ) {
						cell.appendChild( spacer );
						cell.appendChild( badge );
					} else {
						label.parentNode.insertBefore( spacer, label.nextSibling );
						label.parentNode.insertBefore( badge, spacer.nextSibling );
					}
				} );
			}

			if ( 'loading' === document.readyState ) {
				document.addEventListener( 'DOMContentLoaded', addBadges );
			} else {
				addBadges();
			}
		} )();
		</script>
		<?php
	}

	public static function add_username_badge_styles() {
		?>
		<style type="text/css">
		.inactive-user-badge {
			border-radius: 4px;
			display: inline-block;
			font-size: 11px;
			font-weight: 500;
			margin-bottom: 4px;
			margin-top: 4px;
			padding: 2px 8px;
			vertical-align: middle;
		}
		.inactive-user-badge--blocked {
			background: #d63638;
			color: white;
		}
		.inactive-user-badge--inactive {
			background: #f0b849;
			color: #1d2327;
		}
		</style>
		<?php
	}

	public static function add_last_seen_column_head( $columns ) {
		$columns['last_seen'] = __( 'Last seen', 'wpvip' );
		return $columns;
	}

	public static function add_last_seen_sortable_column( $columns ) {
		$columns['last_seen'] = 'last_seen';

		return $columns;
	}

	public static function last_seen_order_by_query_args( $vars ) {
		if ( isset( $vars['orderby'] ) && 'last_seen' === $vars['orderby'] ) {
			$vars['meta_key'] = self::LAST_SEEN_META_KEY;
			$vars['orderby']  = 'meta_value_num';
			// Prevent FOUND_ROWS() error when sorting by last seen
			$vars['count_total'] = false;
		}

		return $vars;
	}

	public static function get_inactive_users_count( $blog_id = null ) {
		$blog_id = $blog_id ?? get_current_blog_id();

		// Use global cache for network-wide queries (blog_id = 0)
		if ( 0 === $blog_id ) {
			$cache_key    = self::get_inactive_users_count_cache_key( $blog_id );
			$cached_count = wp_cache_get( $cache_key, self::LAST_SEEN_CACHE_GROUP );

			if ( false !== $cached_count ) {
				return $cached_count;
			}
		}

		/**
		 * We're doing two separate queries to avoid the query getting too complex and slow since excluding the last_seen meta would add an extra join
		 * multiplying the complexity of the query beneath it
		 */
		// Use our utility method that properly handles network-wide capability filtering
		$inactive_users_with_last_seen_count    = \Automattic\VIP\Security\Utils\Users_Query_Utils::query_users_with_capability_filtering(
			self::get_inactive_users_query_args( 'with_last_seen' ),
			$blog_id,
			true // count only
		);
		$inactive_users_without_last_seen_count = 0;
		if ( self::is_release_date_older_than_cutoff() ) {
			$inactive_users_without_last_seen_count = \Automattic\VIP\Security\Utils\Users_Query_Utils::query_users_with_capability_filtering(
				self::get_inactive_users_query_args( 'without_last_seen' ),
				$blog_id,
				true // count only
			);
		}

		$count = $inactive_users_with_last_seen_count + $inactive_users_without_last_seen_count;

		// Cache the result for global queries (blog_id = 0)
		if ( 0 === $blog_id ) {
			$cache_key = self::get_inactive_users_count_cache_key( $blog_id );
			wp_cache_set( $cache_key, $count, self::LAST_SEEN_CACHE_GROUP, self::INACTIVE_USERS_COUNT_CACHE_TTL ); // phpcs:ignore WordPressVIPMinimum.Performance.LowExpiryCacheTime.CacheTimeUndetermined
		}

		return $count;
	}

	public static function is_release_date_older_than_cutoff() {
		return static::get_last_seen_release_date_timestamp() < self::get_inactivity_timestamp();
	}

	public static function get_last_seen_release_date_timestamp() {
		$release_ts = get_option( self::LAST_SEEN_RELEASE_DATE_TIMESTAMP_OPTION_KEY );
		if ( false === $release_ts ) {
			$release_ts = static::get_fallback_release_date_timestamp();
		}
		return $release_ts;
	}

	/**
	 * 'full' will do a single query with both last_seen and NOT EXISTS clauses which is more expensive.
	 * 'with_last_seen' will do a single query with only last_seen clause.
	 * 'without_last_seen' will do a single query with only NOT EXISTS clause.
	 *
	 *
	 * @param string $select_type 'full' or 'with_last_seen' or 'without_last_seen'
	 */
	public static function get_inactive_users_query_args( $select_type = 'full' ) {
		$inact_ts   = self::get_inactivity_timestamp();
		$release_ts = static::get_last_seen_release_date_timestamp();

		// Users whose last_seen < inactivity cutoff
		$last_seen_or_clauses = array();
		$last_seen_clause     = array(
			'key'     => self::LAST_SEEN_META_KEY,
			'value'   => $inact_ts,
			'type'    => 'NUMERIC',
			'compare' => '<',
		);

		$last_seen_not_exists_clause = array(
			'key'     => self::LAST_SEEN_META_KEY,
			'compare' => 'NOT EXISTS',
		);
		switch ( $select_type ) {
			case 'full':
				$last_seen_or_clauses = array(
					'relation' => 'OR',
					$last_seen_clause,
				);
				if ( $release_ts < $inact_ts ) {
					$last_seen_or_clauses[] = $last_seen_not_exists_clause;
				}
				break;
			case 'with_last_seen':
				$last_seen_or_clauses = $last_seen_clause;
				break;
			case 'without_last_seen':
				if ( $release_ts < $inact_ts ) {
					$last_seen_or_clauses = $last_seen_not_exists_clause;
				}
				break;
			default:
				break;
		}
		/*
		* we are intentionally not excluding users with LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY to keep the query light.
		* This will result in a possible difference between the count and the actual number of inactive users
		*/
		$vars = array(
			// Only consider users that registered before the inactivity threshold
			'date_query' => array(
				array(
					'before' => gmdate( 'Y-m-d H:i:s', self::get_inactivity_timestamp() ),
				),
			),

			// Only consider users that have not been active since the inactivity threshold
			// phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_query
			'meta_query' => array(
				[
					'relation' => 'AND',
					$last_seen_or_clauses,
				],
			),
		);
		// Use capability__in if capabilities are configured, otherwise use role__in
		if ( ! empty( self::$elevated_capabilities ) ) {
				$vars['capability__in'] = self::$elevated_capabilities;
		} else {
				$vars['role__in'] = Capability_Utils::normalize_roles_input( self::$elevated_roles );
		}
		return $vars;
	}
	/**
	 * Filter users list table to show only blocked users, active only when BLOCK mode is enabled
	 */
	public static function last_seen_blocked_users_filter_query_args( $vars ) {
		// Only filter when the “blocked” last_seen_filter is set and valid
		if (
		isset( $_GET['last_seen_filter'] ) &&
		'blocked' === $_GET['last_seen_filter'] &&
		isset( $_GET['last_seen_filter_nonce'] ) &&
		wp_verify_nonce( sanitize_text_field( $_GET['last_seen_filter_nonce'] ), 'last_seen_filter' )
		) {
			// Track blocked users view
			do_action( 'vip_security_blocked_users_view' );

			return array_merge( $vars, self::get_inactive_users_query_args() );
		}

		return $vars;
	}


	public static function add_last_seen_column_date( $default_value, $column_name, $user_id ) {
		if ( 'last_seen' !== $column_name ) {
			return $default_value;
		}

		$last_seen_timestamp = get_user_meta( $user_id, self::LAST_SEEN_META_KEY, true );

		$date = self::get_last_seen_date_string( $last_seen_timestamp );

		if ( ! self::is_block_action_enabled() || ! self::is_considered_inactive( $user_id ) ) {
			return sprintf( '<span>%s</span>', esc_html( $date ) );
		}

		$unblock_link = '';
		if ( current_user_can( 'edit_user', $user_id ) ) {
			$url = add_query_arg( array(
				'action'                => 'reset_last_seen',
				'user_id'               => $user_id,
				'reset_last_seen_nonce' => wp_create_nonce( 'reset_last_seen_action' ),
			) );

			$unblock_link = "<div class='row-actions'><span>User blocked due to inactivity. <a class='reset_last_seen_action' href='" . esc_url( $url ) . "'>" . __( 'Unblock', 'wpvip' ) . '</a></span></div>';
		}
		return sprintf( '<span class="wp-ui-text-notification">%s</span>', esc_html( $date ) ) . $unblock_link;
	}

	/**
	 * Return a readable “last-seen” string.
	 *
	 * – If the event happened < 1 month ago  → “5 hours ago”.
	 * – Otherwise                            → “12 Mar 2025 at 14:07”.
	 *
	 * @param int      $last_seen_timestamp Unix timestamp (already adjusted for site TZ).
	 * @param int|null $now                 Optional. Timestamp to compare against. Defaults to now.
	 * @return string
	 */
	public static function get_last_seen_date_string( $last_seen_timestamp, $now = null ): string {
		if ( ! $last_seen_timestamp ) {
			return __( 'Unknown', 'wpvip' );
		}

		$now  = $now ?? current_datetime()->getTimestamp();
		$diff = $now - $last_seen_timestamp;

		// If the last-seen date is in the future, return "Unknown".
		if ( $diff < 0 ) {
			return __( 'Unknown', 'wpvip' );
		}

		// If the last-seen date is within the last month, show a human-readable diff.
		if ( $diff < MONTH_IN_SECONDS ) {
			return sprintf(
			/* translators: %s: Human-readable time difference, e.g. "5 hours". */
				__( '%s ago', 'wpvip' ),
				human_time_diff( $last_seen_timestamp, $now )
			);
		}

		return sprintf(
		/* translators: 1: Last-seen date, 2: Last-seen time. */
			__( '%1$s at %2$s', 'wpvip' ),
			date_i18n( get_option( 'date_format' ), $last_seen_timestamp ),
			date_i18n( get_option( 'time_format' ), $last_seen_timestamp )
		);
	}

	public static function get_blocked_users_cache_key() {
		return self::BLOCKED_USERS_CACHE_KEY . ( is_network_admin() ? null : get_current_blog_id() );
	}

	public static function get_inactive_users_count_cache_key( $blog_id ) {
		return self::INACTIVE_USERS_COUNT_CACHE_KEY . $blog_id;
	}

	public static function flush_cache() {
		// Clear blocked users cache
		$cache_key = self::get_blocked_users_cache_key();
		wp_cache_delete( $cache_key, self::LAST_SEEN_CACHE_GROUP );

		// Clear inactive users count cache for current blog
		$inactive_users_cache_key = self::get_inactive_users_count_cache_key( get_current_blog_id() );
		wp_cache_delete( $inactive_users_cache_key, self::LAST_SEEN_CACHE_GROUP );

		// Clear inactive users count cache for global queries
		$inactive_users_cache_key = self::get_inactive_users_count_cache_key( 0 );
		wp_cache_delete( $inactive_users_cache_key, self::LAST_SEEN_CACHE_GROUP );
	}

	/**
	 * Add blocked users filter to users list table, active only when BLOCK mode is enabled
	 *
	 * @param array $views The views array.
	 *
	 * @return array The modified views array.
	 */
	public static function add_blocked_users_filter( $views ) {
		$blog_id = is_network_admin() ? null : get_current_blog_id();

		$cache_key         = self::get_blocked_users_cache_key();
		$has_blocked_users = wp_cache_get( $cache_key, self::LAST_SEEN_CACHE_GROUP );

		if ( false === $has_blocked_users ) {
			// Reuse the same logic we use elsewhere to determine if a user is considered blocked
			// so that the link visibility and the actual list stay in sync.
			$query_args = array_merge(
				[
					'blog_id'     => $blog_id,
					'fields'      => 'ID',
					'count_total' => false,
					'number'      => 1, // we only need to know if at least one match exists
				],
				self::get_inactive_users_query_args()
			);

			$users_query = new \WP_User_Query( $query_args );

			$has_blocked_users = ! empty( $users_query->get_results() ) ? 1 : 0;

			// we're using the same granularity for the cache as for the last seen meta
			wp_cache_set( $cache_key, $has_blocked_users, self::LAST_SEEN_CACHE_GROUP, self::BLOCKED_USERS_CACHE_TTL ); // phpcs:ignore WordPressVIPMinimum.Performance.LowExpiryCacheTime.CacheTimeUndetermined
		}

		$views['blocked_users'] = __( 'Blocked Users', 'wpvip' );

		if ( ! $has_blocked_users ) {
			return $views;
		}

		$url = add_query_arg( array(
			'last_seen_filter'       => 'blocked',
			'last_seen_filter_nonce' => wp_create_nonce( 'last_seen_filter' ),
		) );

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$class = isset( $_GET['last_seen_filter'] ) ? 'current' : '';

		$view = '<a class="' . esc_attr( $class ) . '" href="' . esc_url( $url ) . '">' . esc_html( $views['blocked_users'] ) . '</a>';

		$views['blocked_users'] = $view;

		return $views;
	}

	/**
	 * Unblock user action in the WP Admin user list, active only when BLOCK mode is enabled
	 */
	public static function last_seen_unblock_action() {
		$admin_notices_hook_name = is_network_admin() ? 'network_admin_notices' : 'admin_notices';

		if ( isset( $_GET['reset_last_seen_success'] ) && '1' === $_GET['reset_last_seen_success'] ) {
			add_action( $admin_notices_hook_name, function () {
				$class = 'notice notice-success is-dismissible';
				$error = __( 'User unblocked.', 'wpvip' );

				printf( '<div class="%1$s"><p>%2$s</p></div>', esc_attr( $class ), esc_html( $error ) );
			} );
		}

		if ( ! isset( $_GET['user_id'], $_GET['action'] ) || 'reset_last_seen' !== $_GET['action'] ) {
			return;
		}

		$user_id = absint( $_GET['user_id'] );

		$error = null;
		if ( ! isset( $_GET['reset_last_seen_nonce'] ) || ! wp_verify_nonce( sanitize_text_field( $_GET['reset_last_seen_nonce'] ), 'reset_last_seen_action' ) ) {
			$error = __( 'Unable to verify your request', 'wpvip' );
		}

		if ( ! get_userdata( $user_id ) ) {
			$error = __( 'User not found.', 'wpvip' );
		}

		if ( ! current_user_can( 'edit_user', $user_id ) ) {
			$error = __( 'You do not have permission to unblock this user.', 'wpvip' );
		}

		// Additional multisite security check: ensure user belongs to current site
		if ( ! $error && is_multisite() && ! is_user_member_of_blog( $user_id, get_current_blog_id() ) ) {
			$error = __( 'You can only unblock users who are members of this site.', 'wpvip' );
		}

		$ignore_inactivity_check_until = strtotime( '+2 days' );
		if ( ! $error && ! self::ignore_inactivity_check_for_user( $user_id, $ignore_inactivity_check_until ) ) {
			$error = __( 'Unable to unblock user.', 'wpvip' );
		}

		if ( ! $error ) {
			// Track successful user unblock
			$user      = get_userdata( $user_id );
			$user_role = $user && ! empty( $user->roles ) ? $user->roles[0] : '';
			do_action( 'vip_security_user_unblock', $user_id, $user_role );

			self::flush_cache();
		}

		if ( $error ) {
			add_action( $admin_notices_hook_name, function () use ( $error ) {
				$class = 'notice notice-error is-dismissible';

				printf( '<div class="%1$s"><p>%2$s</p></div>', esc_attr( $class ), esc_html( $error ) );
			} );
			return;
		}

		$url = remove_query_arg( array(
			'action',
			'user_id',
			'reset_last_seen_nonce',
		) );

		$url = add_query_arg( array(
			'reset_last_seen_success' => 1,
		), $url );

		if ( wp_safe_redirect( $url ) ) {
			exit();
		}
	}

	public static function ignore_inactivity_check_for_user( $user_id, $until_timestamp = null ) {
		if ( ! $until_timestamp ) {
			$until_timestamp = strtotime( '+2 days' );
		}
		Logger::info(
			self::LOG_FEATURE_NAME,
			'Ignored inactivity check for user',
			array(
				'user_id'         => $user_id,
				'until_timestamp' => $until_timestamp,
			)
		);

		return update_user_meta( $user_id, self::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY, $until_timestamp );
	}

	/**
	 * When the inactive user plugin is first enabled, we want to skip the inactivity check for new users because they might end up
	 * being blocked because of LAST_SEEN_RELEASE_DATE_TIMESTAMP_OPTION_KEY
	 */
	public static function maybe_skip_inactivity_check_for_new_user( $user_id ) {
		$user = get_userdata( $user_id );

		if ( ! $user ) {
			// we shouldn't ever get here, but in case we do we're going to log the error
			Logger::error(
				self::LOG_FEATURE_NAME,
				'User not found in ' . __METHOD__,
				array(
					'user_id' => $user_id,
				)
			);
			return;
		}

		if ( ! self::user_has_elevated_permissions( $user ) ) {
			return;
		}

		self::ignore_inactivity_check_for_user( $user_id );
	}


	/**
	 * Provide a dynamic fallback release date.
	 *
	 * Instead of relying on a constant,
	 * return a timestamp that is ( considered_inactive_after_days + 1 ) days in
	 * the past relative to the current time. This ensures the fallback date is
	 * always older than the inactivity window while remaining environment-
	 * agnostic.
	 *
	 */
	public static function get_fallback_release_date_timestamp(): int|false {
		// If the module has not been initialised (e.g. during unit tests) fall
		// back to 90 days which is the default configured value in ::init().
		$days = (int) ( self::$considered_inactive_after_days ?? 90 ) + 1;

		return strtotime( sprintf( '-%d days', $days ) );
	}

	public static function register_release_date() {
		if ( ( self::is_block_action_enabled() || ! wp_doing_ajax() ) && ! get_option( self::LAST_SEEN_RELEASE_DATE_TIMESTAMP_OPTION_KEY ) ) {
			$time = time();
			// Users without activity metadata get a grace period starting at the release date.
			add_option( self::LAST_SEEN_RELEASE_DATE_TIMESTAMP_OPTION_KEY, $time, '', false );

			Logger::info(
				self::LOG_FEATURE_NAME,
				'Last seen release date registered',
				[
					'timestamp' => $time,
				]
			);
		}
	}

	public static function is_considered_inactive( $user_id ) {
		if ( ! self::should_check_user_last_seen( $user_id ) ) {
			return false;
		}

		$ignore_inactivity_check_until = get_user_meta( $user_id, self::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY, true );
		if ( $ignore_inactivity_check_until && $ignore_inactivity_check_until > time() ) {
			return false;
		}

		$inactivity_timestamp = self::get_inactivity_timestamp();
		$last_seen_timestamp  = get_user_meta( $user_id, self::LAST_SEEN_META_KEY, true );
		if ( $last_seen_timestamp ) {
			return $last_seen_timestamp < $inactivity_timestamp;
		}

		$release_date_timestamp = get_option( self::LAST_SEEN_RELEASE_DATE_TIMESTAMP_OPTION_KEY );
		if ( $release_date_timestamp ) {
			return $release_date_timestamp < $inactivity_timestamp;
		}

		// hardcoded fallback option, in case the release date option gets deleted, we need to use static:: to ensure the test class can override the function
		if ( static::get_fallback_release_date_timestamp() < $inactivity_timestamp ) {
			return true;
		}

		return false;
	}

	private static function get_inactivity_timestamp() {
		$days = self::$considered_inactive_after_days;

		return strtotime( sprintf( '-%d days', $days ) ) + self::LAST_SEEN_UPDATE_USER_META_CACHE_TTL;
	}

	private static function is_block_action_enabled() {
		return 'BLOCK' === self::$mode;
	}

	private static function should_check_user_last_seen( $user_id ) {
		/**
		 * Filters the users that should be skipped when checking/recording the last seen.
		 *
		 * @param array $skip_users The list of user IDs to skip.
		 */
		$skip_users = apply_filters( 'vip_security_boost_skip_inactive_users', array() );
		if ( in_array( $user_id, $skip_users, true ) ) {
			return false;
		}

		$user = get_userdata( $user_id );
		if ( ! $user ) {
			Logger::error(
				self::LOG_FEATURE_NAME,
				'User not found in ' . __METHOD__,
				array(
					'user_id' => $user_id,
				)
			);
			return false;
		}

		// Exclude wpcomvip user from inactivity checks
		if ( Configs::get_bot_login() === $user->user_login ) {
			return false;
		}

		if ( $user->user_registered && strtotime( $user->user_registered ) > self::get_inactivity_timestamp() ) {
			return false;
		}

		return self::user_has_elevated_permissions( $user );
	}

	protected static function user_has_elevated_permissions( $user ) {
		/**
		 * Filters the last seen elevated capabilities that are used to determine if the last seen should be checked.
		 *
		 * @param array $elevated_capabilities The elevated capabilities.
		 */
		$elevated_capabilities = apply_filters( 'vip_security_boost_inactive_users_elevated_capabilities', self::$elevated_capabilities );

		/**
		 * Filters the last seen elevated roles that are used to determine if the last seen should be checked.
		 *
		 * @param array $elevated_roles The elevated roles.
		 */
		$elevated_roles = apply_filters( 'vip_security_boost_inactive_users_elevated_roles', self::$elevated_roles );

		// user_can() is unsafe while the current user is still being resolved; see
		// maybe_block_inactive_user_on_app_password_auth().
		$resolve_capabilities = ! self::is_checking_application_password_auth( $user );

		return Capability_Utils::user_has_elevated_permissions( $user, $elevated_capabilities, $elevated_roles, $resolve_capabilities );
	}
}

Inactive_Users::init();
