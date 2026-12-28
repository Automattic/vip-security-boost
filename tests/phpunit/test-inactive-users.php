<?php

use Automattic\Jetpack\Connection\SSO\Helpers as Jetpack_SSO_Helpers;
use Automattic\VIP\Security\InactiveUsers\Inactive_Users;
use Automattic\VIP\Security\Utils\Testable_Logger;

class InactiveUsersTest extends WP_UnitTestCase {
	private $user_id;
	private $elevated_roles                 = [ 'administrator' ];
	private $considered_inactive_after_days = 90;

	/**
	 * The methods Jetpack adds to every XML-RPC request, after the methods of a user token
	 * request went through jetpack_xmlrpc_methods.
	 */
	private const JETPACK_UNAUTHENTICATED_XMLRPC_METHODS = [
		'jetpack.disconnectBlog',
		'jetpack.jsonAPI',
		'jetpack.featuresAvailable',
		'jetpack.featuresEnabled',
	];

	public function setUp(): void {
		parent::setUp();

		// Create a test user with elevated roles and an old registration date
		$this->user_id = $this->factory->user->create([
			'role'            => 'administrator',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		]);

		if ( ! defined( 'VIP_SECURITY_BOOST_CONFIGS' ) ) {
			define('VIP_SECURITY_BOOST_CONFIGS', [
				'module_configs' => [
					'inactive-users' => [
						'mode'                           => 'BLOCK',
						'considered_inactive_after_days' => 90,
						'roles'                          => $this->elevated_roles,
					],
				],
			]);
		}
		// Let's assume the module has been activated today
		add_option( Inactive_Users::LAST_SEEN_RELEASE_DATE_TIMESTAMP_OPTION_KEY, time() );

		Inactive_Users::init();
	}

	public function tearDown(): void {
		// Clear the static state some tests leave on the class so it cannot leak into the next test.
		$this->static_property( 'application_password_authentication_error' )->setValue( null, null );
		$this->static_property( 'logged_blocked_user_ids' )->setValue( null, [] );
		$this->static_property( 'inactive_denied_user_ids' )->setValue( null, [] );
		$this->static_property( 'inactive_jetpack_xmlrpc_user_id' )->setValue( null, null );
		Jetpack_SSO_Helpers::reset_mock();

		wp_delete_user( $this->user_id );
		parent::tearDown();
	}

	/**
	 * A private static Inactive_Users property, made accessible.
	 */
	private function static_property( string $name ): ReflectionProperty {
		$property = ( new ReflectionClass( Inactive_Users::class ) )->getProperty( $name );
		$property->setAccessible( true );

		return $property;
	}

	/**
	 * Test that add_last_seen_column_head adds a 'Last seen' column to the columns array
	 */
	public function test_add_last_seen_column_head() {
		$initial_columns = [
			'username' => 'Username',
			'email'    => 'Email',
			'role'     => 'Role',
		];

		$result = Inactive_Users::add_last_seen_column_head( $initial_columns );

		$this->assertArrayHasKey( 'last_seen', $result );
		$this->assertEquals( __( 'Last seen', 'wpvip' ), $result['last_seen'] );
		$this->assertEquals( count( $initial_columns ) + 1, count( $result ) );
	}

	/**
	 * Test that record_activity updates the last seen timestamp
	 */
	public function test_record_activity() {
		wp_set_current_user( $this->user_id );

		Inactive_Users::record_activity();

		$last_seen = get_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, true );

		$this->assertNotEmpty( $last_seen );
		$this->assertTrue( is_numeric( $last_seen ) );
		$this->assertLessThanOrEqual( time(), $last_seen );
	}

	/**
	 * Test that a user is correctly identified as inactive
	 */
	public function test_is_considered_inactive() {
		// Set last seen to 91 days ago (beyond the 90-day threshold)
		$old_timestamp = strtotime( '-91 days' );
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, $old_timestamp );

		$this->assertTrue( Inactive_Users::is_considered_inactive( $this->user_id ) );
	}

	/**
	 * Test that a recently active user is not considered inactive
	 */
	public function test_is_not_considered_inactive_for_recent_activity() {
		// Set last seen to yesterday
		$recent_timestamp = strtotime( '-1 day' );
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, $recent_timestamp );

		$this->assertFalse( Inactive_Users::is_considered_inactive( $this->user_id ) );
	}

	/**
	 * Test that ignore_inactivity_check_for_user works correctly
	 */
	public function test_ignore_inactivity_check_for_user() {
		Inactive_Users::init(); // Re-initialize with test config

		// Set user as inactive
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );

		// Ignore inactivity check
		Inactive_Users::ignore_inactivity_check_for_user( $this->user_id );

		$this->assertFalse( Inactive_Users::is_considered_inactive( $this->user_id ) );

		// Verify the ignore until timestamp was set
		$ignore_until = get_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY, true );
		$this->assertNotEmpty( $ignore_until );
		$this->assertTrue( $ignore_until > time() );
	}

	/**
	 * Use the BLOCK fixture without inheriting another test's config constant.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_block_mode_initializes_grace_period_for_existing_administrator() {
		delete_option( Inactive_Users::LAST_SEEN_RELEASE_DATE_TIMESTAMP_OPTION_KEY );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		Inactive_Users::init();

		$this->assertNotFalse( get_option( Inactive_Users::LAST_SEEN_RELEASE_DATE_TIMESTAMP_OPTION_KEY ) );
		$this->assertFalse( Inactive_Users::is_considered_inactive( $this->user_id ) );
	}

	public function test_cron_can_switch_to_inactive_administrator_for_background_work() {
		wp_set_current_user( 0 );
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-100 days' ) );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );
		$this->assertTrue( Inactive_Users::is_considered_inactive( $this->user_id ) );

		add_filter( 'wp_doing_cron', '__return_true' );

		try {
			wp_set_current_user( $this->user_id );

			$this->assertSame( $this->user_id, get_current_user_id() );
			$this->assertTrue( current_user_can( 'manage_options' ) );
		} finally {
			remove_filter( 'wp_doing_cron', '__return_true' );
			wp_set_current_user( 0 );
		}
	}

	/**
	 * Test authentication blocking for inactive users
	 */
	public function test_authenticate_blocks_inactive_users() {
		// Set user as inactive
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );

		$user   = new WP_User( $this->user_id );
		$result = Inactive_Users::maybe_block_inactive_user_on_authenticate( $user );

		$this->assertInstanceOf( 'WP_Error', $result );
		$this->assertEquals( 'inactive_account', $result->get_error_code() );
	}

	/**
	 * Test that authentication for users with non elevated roles are not blocked.
	 */
	public function test_authenticate_does_not_block_nonelevated_roles() {

		// Create a new user with a registration date that should be blocked if it has an elevated role. Starts with no role.
		$new_user_id = $this->factory->user->create([
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-91 days' ) ),
		]);

		update_user_meta( $new_user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );

		// Add all roles to the new user that are not currently elevated.
		global $wp_roles;
		$role_names = array_values( array_diff( array_keys( $wp_roles->roles ), $this->elevated_roles ) );
		$new_user   = new WP_User( $new_user_id );

		foreach ( $role_names as $role_key ) {
			$new_user->add_role( $role_key );
		}

		$result = Inactive_Users::maybe_block_inactive_user_on_authenticate( $new_user );

		$this->assertNotInstanceOf( 'WP_Error', $result );

		wp_delete_user( $new_user_id );
	}

	/**
	 * Test that newly registered users are not considered inactive
	 */
	public function test_new_user_not_considered_inactive() {
		// Create a new user with a recent registration date
		$new_user_id = $this->factory->user->create([
			'role'            => 'editor',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-1 day' ) ),
		]);

		$this->assertFalse( Inactive_Users::is_considered_inactive( $new_user_id ) );

		wp_delete_user( $new_user_id );
	}

	/**
	 * Test that modify_users_list_table_items emits badge markup for inactive
	 * users without mutating the shared WP_User objects (PLTFRM-2468).
	 */
	public function test_modify_users_list_table_items_adds_badges() {
		// Create a mock WP_Users_List_Table
		global $wp_list_table;
		$wp_list_table = $this->getMockBuilder( 'WP_Users_List_Table' )
			->disableOriginalConstructor()
			->getMock();

		// Create test user objects
		$inactive_user             = new stdClass();
		$inactive_user->ID         = $this->user_id;
		$inactive_user->user_login = 'testuser';

		$active_user             = new stdClass();
		$active_user->ID         = $this->factory->user->create([
			'role'            => 'administrator',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-1 day' ) ),
		]);
		$active_user->user_login = 'activeuser';

		// Set up the list table items
		$wp_list_table->items = [ $inactive_user, $active_user ];

		// Make the first user inactive
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );

		// Capture the inline script output.
		ob_start();
		Inactive_Users::modify_users_list_table_items();
		$output = ob_get_clean();

		// The badge markup/payload references the inactive user, not the active one.
		$this->assertStringContainsString( 'inactive-user-badge', $output );
		$this->assertStringContainsString( (string) $this->user_id, $output );
		$this->assertStringNotContainsString( (string) $active_user->ID, $output );

		// The shared WP_User objects must be left untouched so consumers such as
		// Co-Authors Plus still read a clean user_login.
		$this->assertEquals( 'testuser', $wp_list_table->items[0]->user_login );
		$this->assertEquals( 'activeuser', $wp_list_table->items[1]->user_login );

		// Clean up
		wp_delete_user( $active_user->ID );
	}

	/**
	 * Test that modify_users_list_table_items shows correct badge text
	 */
	public function test_modify_users_list_table_items_badge_text() {
		// Create a mock WP_Users_List_Table
		global $wp_list_table;
		$wp_list_table = $this->getMockBuilder( 'WP_Users_List_Table' )
			->disableOriginalConstructor()
			->getMock();

		// Create test user object
		$inactive_user             = new stdClass();
		$inactive_user->ID         = $this->user_id;
		$inactive_user->user_login = 'testuser';

		$wp_list_table->items = [ $inactive_user ];

		// Make the user inactive
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );

		// Capture the inline script output.
		ob_start();
		Inactive_Users::modify_users_list_table_items();
		$output = ob_get_clean();

		// The badge markup is emitted (text depends on the current config) and
		// the user_login is never mutated.
		$this->assertStringContainsString( 'inactive-user-badge', $output );
		$this->assertEquals( 'testuser', $wp_list_table->items[0]->user_login );

		// Should contain either "Blocked: Inactivity" or "Inactive User"
		$this->assertTrue(
			strpos( $output, 'Blocked: Inactivity' ) !== false ||
			strpos( $output, 'Inactive User' ) !== false,
			'Badge should contain either "Blocked: Inactivity" or "Inactive User"'
		);
	}

	/**
	 * Regression test for PLTFRM-2468: the badge must never be appended to the
	 * shared WP_User->user_login, because that value is read by user_row_actions
	 * consumers such as Co-Authors Plus (linked-account lookups).
	 */
	public function test_modify_users_list_table_items_does_not_mutate_user_login() {
		global $wp_list_table;
		$wp_list_table = $this->getMockBuilder( 'WP_Users_List_Table' )
			->disableOriginalConstructor()
			->getMock();

		$inactive_user             = new stdClass();
		$inactive_user->ID         = $this->user_id;
		$inactive_user->user_login = 'linked-user@example.com';

		$wp_list_table->items = [ $inactive_user ];

		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );

		ob_start();
		Inactive_Users::modify_users_list_table_items();
		ob_end_clean();

		// The login must be byte-for-byte preserved: no badge markup, no padding.
		$this->assertSame( 'linked-user@example.com', $wp_list_table->items[0]->user_login );
		$this->assertStringNotContainsString( 'inactive-user-badge', $wp_list_table->items[0]->user_login );
	}

	/**
	 * The inline payload must be hardened so a translated badge string can never
	 * break out of the <script> element.
	 */
	public function test_modify_users_list_table_items_payload_is_script_safe() {
		global $wp_list_table;
		$wp_list_table = $this->getMockBuilder( 'WP_Users_List_Table' )
			->disableOriginalConstructor()
			->getMock();

		$inactive_user             = new stdClass();
		$inactive_user->ID         = $this->user_id;
		$inactive_user->user_login = 'testuser';
		$wp_list_table->items      = [ $inactive_user ];

		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );

		// Inject a hostile translation for the badge text.
		$malicious = 'Inactive </script><script>window.__xss=1;</script>';
		$filter    = static function ( $translation, $text ) use ( $malicious ) {
			if ( 'Blocked: Inactivity' === $text || 'Inactive User' === $text ) {
				return $malicious;
			}
			return $translation;
		};
		add_filter( 'gettext', $filter, 10, 2 );

		ob_start();
		Inactive_Users::modify_users_list_table_items();
		$output = ob_get_clean();

		remove_filter( 'gettext', $filter, 10 );

		// The raw closing-script sequence must not survive into the output: with
		// JSON_HEX_TAG the `<`/`>` are escaped, so the hostile string can no longer
		// break out of the inline <script>. The escaped text remaining inside the
		// JS string literal is inert.
		$this->assertStringNotContainsString( '</script><script>', $output );
		$this->assertStringNotContainsString( '<script>window', $output );
		$this->assertStringContainsString( '\u003C', $output );
	}

	/**
	 * The badge script must be able to locate rows in the network (multisite)
	 * Users table, whose rows carry no `id` attribute. We assert the emitted
	 * script includes the fallback selectors used for that table.
	 */
	public function test_modify_users_list_table_items_supports_network_rows() {
		global $wp_list_table;
		$wp_list_table = $this->getMockBuilder( 'WP_MS_Users_List_Table' )
			->disableOriginalConstructor()
			->getMock();

		$inactive_user             = new stdClass();
		$inactive_user->ID         = $this->user_id;
		$inactive_user->user_login = 'testuser';
		$wp_list_table->items      = [ $inactive_user ];

		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );

		ob_start();
		Inactive_Users::modify_users_list_table_items();
		$output = ob_get_clean();

		// The script emits the network fallbacks (checkbox id and edit-link href)
		// in addition to the single-site row id.
		$this->assertStringContainsString( "'user-'", $output );
		$this->assertStringContainsString( "'blog_'", $output );
		$this->assertStringContainsString( 'user_id=', $output );
		// The edit-link fallback must match the user_id value exactly so that,
		// e.g., user_id=1 does not also match user_id=10 (PR #110 review).
		$this->assertStringContainsString( 'user_id=(\d+)', $output );
		// And the WP_User object is still untouched.
		$this->assertEquals( 'testuser', $wp_list_table->items[0]->user_login );
	}

	/**
	 * Test that modify_users_list_table_items handles empty or invalid list table
	 */
	public function test_modify_users_list_table_items_handles_invalid_input() {
		global $wp_list_table;

		// Test with no list table
		$wp_list_table = null;
		Inactive_Users::modify_users_list_table_items();
		$this->assertTrue( true ); // Should not crash

		// Test with wrong type of list table
		$wp_list_table = new stdClass();
		Inactive_Users::modify_users_list_table_items();
		$this->assertTrue( true ); // Should not crash

		// Test with empty items
		$wp_list_table        = $this->getMockBuilder( 'WP_Users_List_Table' )
			->disableOriginalConstructor()
			->getMock();
		$wp_list_table->items = [];
		Inactive_Users::modify_users_list_table_items();
		$this->assertTrue( true ); // Should not crash
	}

	/**
	 * Test that user with elevated capabilities is tracked
	 */
	public function test_user_with_elevated_capabilities_is_tracked() {
		// Create a new instance with capability configuration
		$inactive_users_class = new class() extends Inactive_Users {
			public static function reset_for_test() {
				self::$elevated_capabilities          = [ 'manage_options' ];
				self::$elevated_roles                 = [];
				self::$mode                           = 'BLOCK';
				self::$considered_inactive_after_days = 90;
			}

			public static function test_user_has_elevated_permissions( $user ) {
				return parent::user_has_elevated_permissions( $user );
			}
		};

		$inactive_users_class::reset_for_test();

		// Create user with manage_options capability
		$cap_user_id = $this->factory->user->create([
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		]);
		$cap_user    = new WP_User( $cap_user_id );
		$cap_user->add_cap( 'manage_options' );

		// User should have elevated permissions due to capability
		$this->assertTrue( $inactive_users_class::test_user_has_elevated_permissions( $cap_user ) );

		wp_delete_user( $cap_user_id );
	}

	/**
	 * Test that capabilities take priority over roles
	 */
	public function test_capabilities_take_priority_over_roles() {
		// Create a new instance with both capability and role configuration
		$inactive_users_class = new class() extends Inactive_Users {
			public static function reset_for_test() {
				self::$elevated_capabilities          = [ 'edit_posts' ];
				self::$elevated_roles                 = [ 'administrator' ];
				self::$mode                           = 'BLOCK';
				self::$considered_inactive_after_days = 90;
			}

			public static function test_user_has_elevated_permissions( $user ) {
				return parent::user_has_elevated_permissions( $user );
			}
		};

		$inactive_users_class::reset_for_test();

		// Create user with only the capability, not the role
		$cap_user_id = $this->factory->user->create([
			'role'            => 'subscriber',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		]);
		$cap_user    = new WP_User( $cap_user_id );
		$cap_user->add_cap( 'edit_posts' );

		// User should have elevated permissions due to capability even without admin role
		$this->assertTrue( $inactive_users_class::test_user_has_elevated_permissions( $cap_user ) );

		wp_delete_user( $cap_user_id );
	}

	/**
	 * Test backward compatibility - roles still work when no capabilities configured
	 */
	public function test_backward_compatibility_roles_work_without_capabilities() {
		// Create a new instance with only role configuration (no capabilities)
		$inactive_users_class = new class() extends Inactive_Users {
			public static function reset_for_test() {
				self::$elevated_capabilities          = [];
				self::$elevated_roles                 = [ 'editor' ];
				self::$mode                           = 'BLOCK';
				self::$considered_inactive_after_days = 90;
			}

			public static function test_user_has_elevated_permissions( $user ) {
				return parent::user_has_elevated_permissions( $user );
			}
		};

		$inactive_users_class::reset_for_test();

		// Create user with editor role
		$editor_user_id = $this->factory->user->create([
			'role'            => 'editor',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		]);
		$editor_user    = new WP_User( $editor_user_id );

		// User should have elevated permissions due to role
		$this->assertTrue( $inactive_users_class::test_user_has_elevated_permissions( $editor_user ) );

		// Create user without elevated role
		$subscriber_user_id = $this->factory->user->create([
			'role'            => 'subscriber',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		]);
		$subscriber_user    = new WP_User( $subscriber_user_id );

		// User should not have elevated permissions
		$this->assertFalse( $inactive_users_class::test_user_has_elevated_permissions( $subscriber_user ) );

		wp_delete_user( $editor_user_id );
		wp_delete_user( $subscriber_user_id );
	}

	/**
	 * Test that modify_users_list_table_items works with WP_MS_Users_List_Table for multisite
	 */
	public function test_modify_users_list_table_items_works_with_multisite_table() {
		// Create a mock WP_MS_Users_List_Table
		global $wp_list_table;
		$wp_list_table = $this->getMockBuilder( 'WP_MS_Users_List_Table' )
			->disableOriginalConstructor()
			->getMock();

		// Create test user object
		$inactive_user             = new stdClass();
		$inactive_user->ID         = $this->user_id;
		$inactive_user->user_login = 'testuser';

		$wp_list_table->items = [ $inactive_user ];

		// Make the user inactive
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );

		// Capture the inline script output.
		ob_start();
		Inactive_Users::modify_users_list_table_items();
		$output = ob_get_clean();

		// Check that the inactive user is badged via output, not via mutation.
		$this->assertStringContainsString( 'inactive-user-badge', $output );
		$this->assertStringContainsString( (string) $this->user_id, $output );
		$this->assertEquals( 'testuser', $wp_list_table->items[0]->user_login );
	}

	/**
	 * Test that add_username_badge_styles outputs CSS with correct classes and colors
	 */
	public function test_add_username_badge_styles_outputs_css() {
		ob_start();
		Inactive_Users::add_username_badge_styles();
		$output = ob_get_clean();

		$this->assertStringContainsString( '.inactive-user-badge', $output );
		$this->assertStringContainsString( '.inactive-user-badge--blocked', $output );
		$this->assertStringContainsString( '.inactive-user-badge--inactive', $output );
		$this->assertStringContainsString( 'background: #d63638', $output );
		$this->assertStringContainsString( 'background: #f0b849', $output );
	}

	/**
	 * Test capability filter
	 */
	public function test_capability_filter() {
		// Create a test to verify the filter works
		$test_capabilities = [ 'custom_capability', 'another_capability' ];

		add_filter( 'vip_security_boost_inactive_users_elevated_capabilities', function () use ( $test_capabilities ) {
			return $test_capabilities;
		});

		// Create instance to test filter application
		$inactive_users_class = new class() extends Inactive_Users {
			public static function get_test_capabilities() {
				$capabilities = self::$elevated_capabilities ?? [];
				return apply_filters( 'vip_security_boost_inactive_users_elevated_capabilities', $capabilities );
			}
		};

		$filtered_caps = $inactive_users_class::get_test_capabilities();
		$this->assertEquals( $test_capabilities, $filtered_caps );

		// Clean up
		remove_all_filters( 'vip_security_boost_inactive_users_elevated_capabilities' );
	}

	/**
	 * Test public method that uses get_last_seen_date_string indirectly.
	 */
	public function test_get_last_seen_date_string_handles_empty_timestamp_correctly() {
		// Example: Replace with a test for a public method that uses get_last_seen_date_string.
		$this->assertSame( 'Unknown', Inactive_Users::get_last_seen_date_string( 0 ) );
		$this->assertSame( 'Unknown', Inactive_Users::get_last_seen_date_string( null ) );
	}

	/**
	 * get_last_seen_date_string() returns unknown (date in the future).
	 */
	public function test_get_last_seen_date_string__handles_future_timestamp_correctly() {
		$fixed_now = 1_700_000_000;                     // 2023-11-14 22:13 UTC
		$two_hours = $fixed_now + 2 * HOUR_IN_SECONDS;  // 2 hours in the future

		$this->assertSame(
			'Unknown',
			Inactive_Users::get_last_seen_date_string( $two_hours, $fixed_now )
		);
	}

	/**
	 * get_last_seen_date_string() returns a relative phrase (< 1 day old).
	 */
	public function test_last_seen_uses_relative_time_for_recent_activity() {
		$fixed_now = 1_700_000_000;                     // 2023-11-14 22:13 UTC
		$two_hours = $fixed_now - 2 * HOUR_IN_SECONDS;  // 2 hours earlier

		$this->assertSame(
			'2 hours ago',
			Inactive_Users::get_last_seen_date_string( $two_hours, $fixed_now )
		);
	}

	/**
	 * get_last_seen_date_string() falls back to absolute date/time (≥ 30 days old).
	 */
	public function test_last_seen_uses_absolute_time_for_older_activity() {
		$fixed_now      = 1_700_000_000;
		$sixty_days_ago = $fixed_now - 60 * DAY_IN_SECONDS;

		// Use deterministic site formats and remember originals.
		$old_date_format = get_option( 'date_format' );
		$old_time_format = get_option( 'time_format' );
		update_option( 'date_format', 'j M Y' ); // "9 Dec 2023"
		update_option( 'time_format', 'H:i' );   // "05:33"

		$expected = sprintf(
			'%1$s at %2$s',
			date_i18n( get_option( 'date_format' ), $sixty_days_ago ),
			date_i18n( get_option( 'time_format' ), $sixty_days_ago )
		);

		$this->assertSame(
			$expected,
			Inactive_Users::get_last_seen_date_string( $sixty_days_ago, $fixed_now )
		);

		// Restore environment.
		update_option( 'date_format', $old_date_format );
		update_option( 'time_format', $old_time_format );
	}

	/**
	 * Test that a user is considered inactive if the fallback date is in the past
	 */
	public function test_is_considered_inactive_fallback_past_date() {
		// Create a new user with an old registration date
		$new_user_id = $this->factory->user->create([
			'role'            => 'administrator',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '2025-01-01 00:00:00' ) ),
		]);

		delete_option( Inactive_Users::LAST_SEEN_RELEASE_DATE_TIMESTAMP_OPTION_KEY );
		delete_user_meta( $new_user_id, Inactive_Users::LAST_SEEN_META_KEY );
		delete_user_meta( $new_user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		$this->assertTrue( Inactive_Users::is_considered_inactive( $new_user_id ) );
		wp_delete_user( $new_user_id );
	}

	/**
	 * Test that the vip_site_details_index_security_boost_data filter is added and works correctly
	 */
	public function test_vip_site_details_index_security_boost_data_filter_is_added() {
		$this->markTestSkipped( 'Skipping for now since SDS sync is temporarily disabled' );

		// Verify the filter is added during init
		// @phpstan-ignore-next-line deadCode.unreachable
		$this->assertNotFalse( has_filter( 'vip_site_details_index_security_boost_data', [ 'Automattic\VIP\Security\InactiveUsers\Inactive_Users', 'add_inactive_users_count_to_sds_payload' ] ) );

		// Test that the filter works by applying it
		$initial_data  = [ 'some_key' => 'some_value' ];
		$filtered_data = apply_filters( 'vip_site_details_index_security_boost_data', $initial_data );

		// Verify the filter was applied and our data was added
		$this->assertArrayHasKey( 'inactive_users_count', $filtered_data );
		$this->assertIsInt( $filtered_data['inactive_users_count'] );

		// Verify the network-wide count is added only in multisite
		if ( is_multisite() ) {
			$this->assertArrayHasKey( 'inactive_users_count_all_blogs', $filtered_data );
			$this->assertIsInt( $filtered_data['inactive_users_count_all_blogs'] );
		}

		// Verify original data is preserved
		$this->assertEquals( 'some_value', $filtered_data['some_key'] );
	}

	/**
	 * Test that add_inactive_users_count_to_sds_payload returns correct count for inactive users
	 */
	public function test_add_inactive_users_count_to_sds_payload_returns_correct_count() {
		// Create additional inactive users
		$inactive_user_1 = $this->factory->user->create([
			'role'            => 'administrator',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		]);
		delete_user_meta( $inactive_user_1, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		$inactive_user_2 = $this->factory->user->create([
			'role'            => 'administrator',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		]);
		delete_user_meta( $inactive_user_2, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		// Make them inactive by setting old last seen timestamps
		update_user_meta( $inactive_user_1, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );
		update_user_meta( $inactive_user_2, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );

		$result = Inactive_Users::add_inactive_users_count_to_sds_payload( [] );

		// Should have 3 inactive users (the ones we created)
		$this->assertEquals( 2, $result['inactive_users_count'] );

		// Clean up
		wp_delete_user( $inactive_user_1 );
		wp_delete_user( $inactive_user_2 );
	}

	/**
	 * Test that add_inactive_users_count_to_sds_payload returns correct counts for multisite networks
	 * Each site should have its own count of inactive users
	 */
	public function test_add_inactive_users_count_to_sds_payload_multisite_counts() {
		if ( ! is_multisite() ) {
			$this->markTestSkipped( 'This test requires multisite to be enabled' );
		}

		// Create two additional sites
		$site_1_id = $this->factory->blog->create();
		$site_2_id = $this->factory->blog->create();

		// Create users for site 1
		$site_1_user_1 = $this->factory->user->create([
			'role'            => 'administrator',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		]);
		delete_user_meta( $site_1_user_1, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );
		$site_1_user_2 = $this->factory->user->create([
			'role'            => 'administrator',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		]);
		delete_user_meta( $site_1_user_2, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		// Create users for site 2
		$site_2_user_1 = $this->factory->user->create([
			'role'            => 'administrator',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		]);
		delete_user_meta( $site_2_user_1, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );
		$site_2_user_2 = $this->factory->user->create([
			'role'            => 'administrator',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		]);
		delete_user_meta( $site_2_user_2, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );
		$site_2_user_3 = $this->factory->user->create([
			'role'            => 'administrator',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		]);
		delete_user_meta( $site_2_user_3, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		// Switch to site 1 and add users to it
		// phpcs:ignore WordPressVIPMinimum.Functions.RestrictedFunctions.switch_to_blog_switch_to_blog
		switch_to_blog( $site_1_id );
		add_user_to_blog( $site_1_id, $site_1_user_1, 'administrator' );
		delete_user_meta( $site_1_user_1, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );
		add_user_to_blog( $site_1_id, $site_1_user_2, 'administrator' );
		delete_user_meta( $site_1_user_2, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		// Make site 1 users inactive
		update_user_meta( $site_1_user_1, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );
		update_user_meta( $site_1_user_2, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );

		// Test site 1 count - role__in in WP_User_Query filters by current site roles,
		// so only users with administrator role on site 1 are counted
		$site_1_result = Inactive_Users::add_inactive_users_count_to_sds_payload( [] );
		$this->assertEquals( 2, $site_1_result['inactive_users_count'], 'Site 1 should count 2 inactive users with roles on this site' );

		restore_current_blog();

		// Switch to site 2 and add users to it
		// phpcs:ignore WordPressVIPMinimum.Functions.RestrictedFunctions.switch_to_blog_switch_to_blog
		switch_to_blog( $site_2_id );
		add_user_to_blog( $site_2_id, $site_2_user_1, 'administrator' );
		delete_user_meta( $site_2_user_1, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );
		add_user_to_blog( $site_2_id, $site_2_user_2, 'administrator' );
		delete_user_meta( $site_2_user_2, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );
		add_user_to_blog( $site_2_id, $site_2_user_3, 'administrator' );
		delete_user_meta( $site_2_user_3, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		// Make site 2 users inactive
		update_user_meta( $site_2_user_1, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );
		update_user_meta( $site_2_user_2, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );
		update_user_meta( $site_2_user_3, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );

		// Test site 2 count - only users with administrator role on site 2 are counted
		$site_2_result = Inactive_Users::add_inactive_users_count_to_sds_payload( [] );
		$this->assertEquals( 3, $site_2_result['inactive_users_count'], 'Site 2 should count 3 inactive users with roles on this site' );

		restore_current_blog();

		// Flush cache to ensure accurate counts
		Inactive_Users::flush_cache();

		// Test network-wide count - all users with administrator role are counted
		$network_result = Inactive_Users::add_inactive_users_count_to_sds_payload( [] );
		$this->assertEquals( 5, $network_result['inactive_users_count_all_blogs'], 'Network-wide should count 5 inactive users with roles on any site' );

		// Clean up users
		wp_delete_user( $site_1_user_1 );
		wp_delete_user( $site_1_user_2 );
		wp_delete_user( $site_2_user_1 );
		wp_delete_user( $site_2_user_2 );
		wp_delete_user( $site_2_user_3 );
	}

	/**
	 * Test the new Users_Query_Utils::query_users_with_capability_filtering method
	 */
	public function test_users_query_utils_capability_filtering() {
		if ( ! is_multisite() ) {
			$this->markTestSkipped( 'This test requires multisite to be enabled' );
		}

		// Create a site and users with different roles
		$site_id = $this->factory->blog->create();

		$admin_user  = $this->factory->user->create( [ 'role' => 'administrator' ] );
		$editor_user = $this->factory->user->create( [ 'role' => 'editor' ] );

		// Add users to the site
		// phpcs:ignore WordPressVIPMinimum.Functions.RestrictedFunctions.switch_to_blog_switch_to_blog
		switch_to_blog( $site_id );
		add_user_to_blog( $site_id, $admin_user, 'administrator' );
		add_user_to_blog( $site_id, $editor_user, 'editor' );
		restore_current_blog();

		// Test 1: Site-specific query with capability filtering
		$site_count = \Automattic\VIP\Security\Utils\Users_Query_Utils::query_users_with_capability_filtering(
			[ 'capability__in' => [ 'manage_options' ] ],
			$site_id,
			true // count only
		);

		$this->assertEquals( 1, $site_count, 'Site-specific query should return 1 user with manage_options capability' );

		// Test our new utility method with capability filtering
		$network_user_ids = \Automattic\VIP\Security\Utils\Users_Query_Utils::query_users_with_capability_filtering(
			[ 'capability__in' => [ 'manage_options' ] ],
			0, // network-wide
			false // return user IDs
		);

		// Our utility should properly filter by capabilities
		$this->assertContains( $admin_user, $network_user_ids, 'Network-wide query should include our admin user' );
		$this->assertNotContains( $editor_user, $network_user_ids, 'Network-wide query should not include editor user' );

		// Test count as well
		$network_count = \Automattic\VIP\Security\Utils\Users_Query_Utils::query_users_with_capability_filtering(
			[ 'capability__in' => [ 'manage_options' ] ],
			0, // network-wide
			true // count only
		);

		// Should be at least 1 (our admin user), but may include other admin users from test setup
		$this->assertGreaterThanOrEqual( 1, $network_count, 'Network-wide count should include at least our admin user' );
		$this->assertEquals( count( $network_user_ids ), $network_count, 'Count should match array length' );

		// Clean up
		wp_delete_user( $admin_user );
		wp_delete_user( $editor_user );
	}

	/**
	 * Test that the integrated get_inactive_users_count method now works correctly with network-wide queries
	 */
	public function test_integrated_get_inactive_users_count_network_wide() {
		if ( ! is_multisite() ) {
			$this->markTestSkipped( 'This test requires multisite to be enabled' );
		}

		// Create a site and users with different roles
		$site_id = $this->factory->blog->create();

		$admin_user = $this->factory->user->create([
			'role'            => 'administrator',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		]);

		$editor_user = $this->factory->user->create([
			'role'            => 'editor',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		]);

		// Add users to the site with their respective roles
		// phpcs:ignore WordPressVIPMinimum.Functions.RestrictedFunctions.switch_to_blog_switch_to_blog
		switch_to_blog( $site_id );
		add_user_to_blog( $site_id, $admin_user, 'administrator' );
		add_user_to_blog( $site_id, $editor_user, 'editor' );
		restore_current_blog();

		// Make all users inactive
		update_user_meta( $admin_user, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );
		update_user_meta( $editor_user, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );

		// Remove ignore flags
		delete_user_meta( $admin_user, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );
		delete_user_meta( $editor_user, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		// Flush cache to ensure fresh counts
		Inactive_Users::flush_cache();

		// Test the integrated method with network-wide query (blog_id=0)
		$network_count = Inactive_Users::get_inactive_users_count( 0 );

		// The integrated method should now properly filter by capabilities/roles
		// It should include admin users but not editor users (based on the default config)
		$this->assertGreaterThanOrEqual( 1, $network_count, 'Network-wide count should include at least our admin user' );

		// Test site-specific query still works
		// phpcs:ignore WordPressVIPMinimum.Functions.RestrictedFunctions.switch_to_blog_switch_to_blog
		switch_to_blog( $site_id );
		$site_count = Inactive_Users::get_inactive_users_count( $site_id );
		restore_current_blog();

		$this->assertEquals( 1, $site_count, 'Site-specific count should only include administrator users' );

		// Clean up
		wp_delete_user( $admin_user );
		wp_delete_user( $editor_user );
	}

	/**
	 * Test that only inactive are returned for the blocked filter
	 */
	public function test_only_inactive_and_release_users_are_returned_blocked_filter(): void {
		// Simulate a "blocked" user filter request with nonce
		$_GET['last_seen_filter']       = 'blocked';
		$_GET['last_seen_filter_nonce'] = wp_create_nonce( 'last_seen_filter' );

		$cutoff = strtotime( '-' . $this->considered_inactive_after_days . ' days' );

		// User #1: Inactive — last seen before cutoff, no ignore meta
		$u1 = $this->factory()->user->create([
			'user_registered' => gmdate( 'Y-m-d H:i:s', $cutoff - WEEK_IN_SECONDS ),
			'role'            => 'administrator',
		]);
		update_user_meta( $u1, Inactive_Users::LAST_SEEN_META_KEY, $cutoff - DAY_IN_SECONDS );
		delete_user_meta( $u1, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );
		$this->assertTrue( Inactive_Users::is_considered_inactive( $u1 ) );

		// User #2: Active — last seen after cutoff
		$u2 = $this->factory()->user->create([
			'role' => 'administrator',
		]);
		update_user_meta( $u2, Inactive_Users::LAST_SEEN_META_KEY, $cutoff + DAY_IN_SECONDS );
		delete_user_meta( $u2, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );
		$this->assertFalse( Inactive_Users::is_considered_inactive( $u2 ) );

		// User #3: Ignored — last seen before cutoff, but ignore-until is in the future
		$u3 = $this->factory()->user->create([
			'user_registered' => gmdate( 'Y-m-d H:i:s', $cutoff - DAY_IN_SECONDS ),
			'role'            => 'administrator',
		]);
		update_user_meta( $u3, Inactive_Users::LAST_SEEN_META_KEY, $cutoff - DAY_IN_SECONDS );
		update_user_meta( $u3, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY, time() + DAY_IN_SECONDS );
		$this->assertFalse( Inactive_Users::is_considered_inactive( $u3 ) );

		// User #4: Inactive — no last seen, registered before cutoff, release timestamp forced into past
		update_option( Inactive_Users::LAST_SEEN_RELEASE_DATE_TIMESTAMP_OPTION_KEY, 0 );
		$u4 = $this->factory()->user->create([
			'user_registered' => gmdate( 'Y-m-d H:i:s', $cutoff - DAY_IN_SECONDS ),
			'role'            => 'administrator',
		]);
		delete_user_meta( $u4, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );
		$this->assertTrue( Inactive_Users::is_considered_inactive( $u4 ) );

		// Run user query using blocked filter args
		$vars  = Inactive_Users::last_seen_blocked_users_filter_query_args( [] );
		$q     = new WP_User_Query( $vars );
		$found = wp_list_pluck( $q->get_results(), 'ID' );

		// Clean up GET globals
		unset( $_GET['last_seen_filter'], $_GET['last_seen_filter_nonce'] );
		// Assert: only u1 and u4 should be returned
		$this->assertContains( $u1, $found );

		$this->assertContains( $u4, $found );
		$this->assertNotContains( $u2, $found );

		// exception to the rule: $u3 is being listed, although it's not blocked, because we don't use the ignore flag for querying
		$this->assertContains( $u3, $found );

		// Cleanup created users
		wp_delete_user( $u1 );
		wp_delete_user( $u2 );
		wp_delete_user( $u3 );
		wp_delete_user( $u4 );
	}

	/**
	 * Test multisite security: admin can only unblock users who are members of current site
	 */
	public function test_multisite_unblock_when_user_not_member_of_site() {
		if ( ! is_multisite() ) {
			$this->markTestSkipped( 'This test requires multisite to be enabled' );
		}

		// Create a user who will be an admin on the current site
		$network_user_id = $this->factory->user->create([
			'role'            => 'administrator',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		]);

		// Make the user inactive
		update_user_meta( $network_user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );
		delete_user_meta( $network_user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		// Create a second site
		$site_2_id = $this->factory->blog->create();

		// Remove the user from the current site and add them to site 2
		remove_user_from_blog( $network_user_id, get_current_blog_id() );
		// phpcs:ignore WordPressVIPMinimum.Functions.RestrictedFunctions.switch_to_blog_switch_to_blog
		switch_to_blog( $site_2_id );
		add_user_to_blog( $site_2_id, $network_user_id, 'administrator' );
		restore_current_blog();

		// Create an admin user on the current site
		$current_site_admin = $this->factory->user->create([
			'role' => 'administrator',
		]);

		// Set the current user to the admin of the current site
		wp_set_current_user( $current_site_admin );

		// Verify the network user is not a member of the current site
		$this->assertFalse( is_user_member_of_blog( $network_user_id, get_current_blog_id() ), 'Network user should not be a member of the current site' );

		// Simulate the unblock action request
		$_GET['action']                = 'reset_last_seen';
		$_GET['user_id']               = $network_user_id;
		$_GET['reset_last_seen_nonce'] = wp_create_nonce( 'reset_last_seen_action' );

		// Call the unblock action method
		Inactive_Users::last_seen_unblock_action();

		// Verify that notice was displayed
		set_current_screen( 'users' );
		ob_start();
		do_action( 'admin_notices' );
		$output = ob_get_clean();
		$this->assertStringContainsString( 'You do not have permission to unblock this user.', $output );

		// Clean up
		wp_delete_user( $network_user_id );
		wp_delete_user( $current_site_admin );
		unset( $_GET['action'], $_GET['user_id'], $_GET['reset_last_seen_nonce'] );
	}

	/**
	 * Test multisite security: admin can unblock users who ARE members of current site
	 */
	public function test_multisite_unblock_when_user_is_member_of_site() {
		if ( ! is_multisite() ) {
			$this->markTestSkipped( 'This test requires multisite to be enabled' );
		}

		// Create a user who IS a member of the current site
		$site_user_id = $this->factory->user->create([
			'role'            => 'administrator',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		]);

		// Make the user inactive
		update_user_meta( $site_user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );
		delete_user_meta( $site_user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		// Set the current user to be a super admin (who can edit any user)
		$super_admin_id = $this->factory->user->create([
			'role' => 'administrator',
		]);
		grant_super_admin( $super_admin_id );
		wp_set_current_user( $super_admin_id );

		// Verify the user IS a member of the current site
		$this->assertTrue( is_user_member_of_blog( $site_user_id, get_current_blog_id() ) );

		// Verify the user is initially inactive
		$this->assertTrue( Inactive_Users::is_considered_inactive( $site_user_id ) );

		// Verify the current user has edit_user capability for this user
		$this->assertTrue( current_user_can( 'edit_user', $site_user_id ), 'Super admin should have edit_user capability for any user' );

		// Simulate the unblock action request
		$_GET['action']                = 'reset_last_seen';
		$_GET['user_id']               = $site_user_id;
		$_GET['reset_last_seen_nonce'] = wp_create_nonce( 'reset_last_seen_action' );

		// Mock wp_safe_redirect to prevent actual redirect during test
		add_filter( 'wp_redirect', function () {
			// Just return false to prevent actual redirect
			return false;
		});

		// Call the unblock action method
		Inactive_Users::last_seen_unblock_action();

		// Verify that the user was successfully unblocked (should no longer be considered inactive)
		$this->assertFalse( Inactive_Users::is_considered_inactive( $site_user_id ) );

		// Clean up
		wp_delete_user( $site_user_id );
		wp_delete_user( $super_admin_id );
		unset( $_GET['action'], $_GET['user_id'], $_GET['reset_last_seen_nonce'] );
	}

	/**
	 * Test that single-site unblock action works
	 */
	public function test_single_site_unblock_action() {
		if ( is_multisite() ) {
			$this->markTestSkipped( 'This test is for single-site installations only' );
		}

		// Create a user
		$user_id = $this->factory->user->create([
			'role'            => 'administrator',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		]);

		// Make the user inactive
		update_user_meta( $user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );
		delete_user_meta( $user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		// Create an admin user
		$admin_user_id = $this->factory->user->create([
			'role' => 'administrator',
		]);

		// Set the current user to the admin
		wp_set_current_user( $admin_user_id );

		// Verify the user is initially inactive
		$this->assertTrue( Inactive_Users::is_considered_inactive( $user_id ) );

		// Simulate the unblock action request
		$_GET['action']                = 'reset_last_seen';
		$_GET['user_id']               = $user_id;
		$_GET['reset_last_seen_nonce'] = wp_create_nonce( 'reset_last_seen_action' );

		// Mock wp_safe_redirect to prevent actual redirect during test
		add_filter( 'wp_redirect', function () {
			return false;
		});

		// Call the unblock action method
		Inactive_Users::last_seen_unblock_action();

		// Verify that the user was successfully unblocked (should no longer be considered inactive)
		$this->assertFalse( Inactive_Users::is_considered_inactive( $user_id ) );

		// Clean up
		wp_delete_user( $user_id );
		wp_delete_user( $admin_user_id );
		unset( $_GET['action'], $_GET['user_id'], $_GET['reset_last_seen_nonce'] );
	}

	/**
	 * Test that record_activity() clears stale last seen meta and records fresh
	 * activity for an inactive user in REPORT mode.
	 *
	 * This is a regression test for the bug where REPORT mode created a permanent
	 * inactive flag: the early-return in record_activity() only checked
	 * is_considered_inactive() without also checking is_block_action_enabled(),
	 * so once a user was flagged inactive in REPORT mode, their activity was
	 * never recorded again — making the flag permanent.
	 */
	public function test_record_activity_clears_meta_and_records_activity_in_report_mode() {
		// Create anonymous subclass to set mode to REPORT.
		$inactive_users_class = new class() extends Inactive_Users {
			public static function reset_for_test() {
				self::$mode                           = 'REPORT';
				self::$elevated_roles                 = [ 'administrator' ];
				self::$considered_inactive_after_days = 90;
			}
		};

		$inactive_users_class::reset_for_test();

		// Create an inactive admin user.
		$user_id = $this->factory->user->create( [
			'role'            => 'administrator',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		] );
		delete_user_meta( $user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		$old_timestamp = strtotime( '-91 days' );
		update_user_meta( $user_id, Inactive_Users::LAST_SEEN_META_KEY, $old_timestamp );

		// Confirm the user is considered inactive.
		$this->assertTrue( Inactive_Users::is_considered_inactive( $user_id ) );

		// Simulate the user being logged in and clear the cache so record_activity() proceeds.
		wp_set_current_user( $user_id );
		wp_cache_delete( $user_id, Inactive_Users::LAST_SEEN_CACHE_GROUP );

		// Call record_activity() — in REPORT mode this should clear stale meta and record fresh activity.
		Inactive_Users::record_activity();

		// The user should no longer be considered inactive.
		$new_timestamp = get_user_meta( $user_id, Inactive_Users::LAST_SEEN_META_KEY, true );
		$this->assertGreaterThan( $old_timestamp, (int) $new_timestamp, 'record_activity() should record fresh last_seen in REPORT mode for inactive users' );
		$this->assertFalse( Inactive_Users::is_considered_inactive( $user_id ), 'User should no longer be considered inactive after record_activity() in REPORT mode' );

		// Clean up.
		wp_delete_user( $user_id );
	}

	/**
	 * Test that record_activity() still skips updating last seen for inactive users in BLOCK mode.
	 *
	 * In BLOCK mode, inactive users must be manually unblocked by an admin before
	 * their activity is recorded again.
	 */
	public function test_record_activity_skips_inactive_user_in_block_mode() {
		// Explicitly reset mode to BLOCK, since prior tests may have changed the static property.
		$inactive_users_class = new class() extends Inactive_Users {
			public static function reset_for_test() {
				self::$mode                           = 'BLOCK';
				self::$elevated_roles                 = [ 'administrator' ];
				self::$considered_inactive_after_days = 90;
			}
		};

		$inactive_users_class::reset_for_test();

		// Create an inactive admin user.
		$user_id = $this->factory->user->create( [
			'role'            => 'administrator',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		] );
		delete_user_meta( $user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		$old_timestamp = strtotime( '-91 days' );
		update_user_meta( $user_id, Inactive_Users::LAST_SEEN_META_KEY, $old_timestamp );

		// Confirm the user is considered inactive.
		$this->assertTrue( Inactive_Users::is_considered_inactive( $user_id ) );

		// Simulate the user being logged in and clear the cache.
		wp_set_current_user( $user_id );
		wp_cache_delete( $user_id, Inactive_Users::LAST_SEEN_CACHE_GROUP );

		// Call record_activity() — in BLOCK mode this should early-return.
		Inactive_Users::record_activity();

		// The last seen timestamp should NOT have been updated.
		$new_timestamp = get_user_meta( $user_id, Inactive_Users::LAST_SEEN_META_KEY, true );
		$this->assertEquals( $old_timestamp, (int) $new_timestamp, 'record_activity() should NOT update last_seen in BLOCK mode for inactive users' );

		// Clean up.
		wp_delete_user( $user_id );
	}

	/**
	 * Test XML-RPC authentication for inactive users returns proper error message
	 */
	public function test_xmlrpc_authentication_inactive_user_error_message() {
		// Create an inactive user
		$user_id = $this->factory->user->create([
			'role'            => 'administrator',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		]);
		update_user_meta( $user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );
		delete_user_meta( $user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );
		$user = new WP_User( $user_id );

		// Test authentication with inactive user
		$result = Inactive_Users::maybe_block_inactive_user_on_authenticate( $user );
		if ( ! defined( 'XMLRPC_REQUEST' ) ) {
			define( 'XMLRPC_REQUEST', true );
		}
		// Verify that authentication returns an error
		$this->assertInstanceOf( 'WP_Error', $result );
		$this->assertEquals( 'inactive_account', $result->get_error_code() );
		$this->assertEquals( '<strong>Error</strong>: Your account has been flagged as inactive. Please contact your site Administrator.', $result->get_error_message() );

		// check that if we pass a WP_Error to the filter, the xmlrpc_login_error filter is added
		remove_all_filters( 'xmlrpc_login_error' );
		Inactive_Users::maybe_block_inactive_user_on_app_password_auth( true, $user );
		$result = Inactive_Users::maybe_block_inactive_user_on_authenticate( new \WP_Error( 'random_error', 'random error' ) );

		$this->assertTrue( has_filter( 'xmlrpc_login_error' ) !== false );
		$error = apply_filters( 'xmlrpc_login_error', null );
		$this->assertInstanceOf( 'IXR_Error', $error );
		$this->assertEquals( 403, $error->code );
		$this->assertEquals( 'Your account has been flagged as inactive. Please contact your site Administrator.', $error->message );

		wp_delete_user( $user_id );
	}

	/**
	 * Test application password authentication for inactive users
	 */
	public function test_application_password_authentication_inactive_user() {
		// Create an inactive user
		$user_id = $this->factory->user->create([
			'role'            => 'administrator',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		]);
		update_user_meta( $user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );
		delete_user_meta( $user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );
		$user = new WP_User( $user_id );

		// Test application password availability for inactive user
		$available = Inactive_Users::maybe_block_inactive_user_on_app_password_auth( true, $user );
		$this->assertFalse( $available );

		// Verify that the error was stored properly for REST API usage
		$error = $this->static_property( 'application_password_authentication_error' )->getValue();

		$this->assertInstanceOf( 'WP_Error', $error );
		$this->assertEquals( 'inactive_account', $error->get_error_code() );
		$this->assertEquals( 'Your account has been flagged as inactive. Please contact your site Administrator.', $error->get_error_message() );
		$this->assertEquals( 403, $error->get_error_data()['status'] );

		wp_delete_user( $user_id );
	}

	/**
	 * An inactive account presenting a session cookie is rejected without its session being
	 * revoked: WordPress reports only the resolved user ID, so the cookie cannot be proven to be
	 * the credential that resolved the request. The same cookie works again once the account
	 * is eligible.
	 *
	 * @dataProvider cookie_session_cases
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_cookie_session_enforces_inactivity_policy( string $scheme, bool $inactive, bool $temporary_exemption, bool $blocked ): void {
		// phpcs:disable WordPressVIPMinimum.Variables.RestrictedVariables.cache_constraints___COOKIE -- Set and restore the request cookie fixture.
		$last_seen = $inactive ? strtotime( '-100 days' ) : time();
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, $last_seen );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		if ( $temporary_exemption ) {
			update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY, time() + DAY_IN_SECONDS );
		}

		// Use a capability granted only by a filter that needs the resolved user.
		$elevated_capabilities = static function () {
			return [ 'test_inactive_users_elevated_capability' ];
		};
		$grant_capability      = static function ( $allcaps, $caps, $args, $user ) {
			if ( wp_get_current_user()->ID === $user->ID ) {
				$allcaps['test_inactive_users_elevated_capability'] = true;
			}

			return $allcaps;
		};

		global $current_user;
		$previous_user    = $current_user;
		$previous_cookies = $_COOKIE;
		$previous_server  = $_SERVER;
		$previous_screen  = get_current_screen();
		$expiration       = time() + HOUR_IN_SECONDS;
		$sessions         = WP_Session_Tokens::get_instance( $this->user_id );
		$token            = $sessions->create( $expiration );
		$other_token      = $sessions->create( $expiration );
		// WordPress defines the cookie names at runtime; constant() keeps static analysis from looking for them.
		$cookie_keys = [
			'auth'        => constant( 'AUTH_COOKIE' ),
			'secure_auth' => constant( 'SECURE_AUTH_COOKIE' ),
			'logged_in'   => constant( 'LOGGED_IN_COOKIE' ),
		];

		$published_user_ids = [];
		$record_user_change = static function () use ( &$published_user_ids ) {
			$published_user_ids[] = wp_get_current_user()->ID;
		};

		add_filter( 'vip_security_boost_inactive_users_elevated_capabilities', $elevated_capabilities );
		add_filter( 'user_has_cap', $grant_capability, 10, 4 );
		add_action( 'set_current_user', $record_user_change );

		try {
			$_SERVER['HTTPS']       = 'secure_auth' === $scheme ? 'on' : 'off';
			$_SERVER['SERVER_PORT'] = 'secure_auth' === $scheme ? '443' : '80';
			set_current_screen( 'logged_in' === $scheme ? 'front' : 'dashboard' );
			$_COOKIE      = [ $cookie_keys[ $scheme ] => wp_generate_auth_cookie( $this->user_id, $expiration, $scheme, $token ) ];
			$current_user = null;
			$expected_id  = $blocked ? 0 : $this->user_id;

			$this->assertSame( $expected_id, wp_get_current_user()->ID );
			// Observers run once and see the anonymous user when the account is blocked.
			$this->assertSame( [ $expected_id ], $published_user_ids );
			$this->assertTrue( $sessions->verify( $token ) );
			$this->assertTrue( $sessions->verify( $other_token ) );

			if ( $blocked ) {
				$this->assertSame( $last_seen, (int) get_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, true ) );

				// A denial stands for the rest of its request. Start a new one, where the unrevoked
				// cookie is usable again now that the account is eligible.
				update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, time() );
				$this->static_property( 'inactive_denied_user_ids' )->setValue( null, [] );
				$current_user = null;

				$this->assertSame( $this->user_id, wp_get_current_user()->ID );
			}
		} finally {
			remove_action( 'set_current_user', $record_user_change );
			remove_filter( 'user_has_cap', $grant_capability, 10 );
			remove_filter( 'vip_security_boost_inactive_users_elevated_capabilities', $elevated_capabilities );
			set_current_screen( $previous_screen );
			$current_user = $previous_user;
			$_COOKIE      = $previous_cookies;
			$_SERVER      = $previous_server;
		}
		// phpcs:enable WordPressVIPMinimum.Variables.RestrictedVariables.cache_constraints___COOKIE
	}

	public static function cookie_session_cases(): array {
		return [
			'inactive HTTP admin cookie'    => [ 'auth', true, false, true ],
			'inactive HTTPS admin cookie'   => [ 'secure_auth', true, false, true ],
			'inactive front-end cookie'     => [ 'logged_in', true, false, true ],
			'active front-end cookie'       => [ 'logged_in', false, false, false ],
			'inactive with temporary grace' => [ 'logged_in', true, true, false ],
		];
	}

	/**
	 * A separate authenticator may resolve the inactive account without any request cookie, while
	 * validating one of its cookies explicitly, or while the request presents that account's valid
	 * cookie. WordPress reports only the final user ID, so none of this proves that the cookie
	 * authenticated the request: the session is never revoked, and the inactive account is still
	 * rejected whenever it is the account that got resolved.
	 *
	 * @dataProvider separate_authenticator_cases
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_separate_authenticator_does_not_revoke_inactive_user_session( bool $request_cookie, bool $explicit_validation, bool $same_account ): void {
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-100 days' ) );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		$expiration  = time() + HOUR_IN_SECONDS;
		$sessions    = WP_Session_Tokens::get_instance( $this->user_id );
		$token       = $sessions->create( $expiration );
		$cookie      = wp_generate_auth_cookie( $this->user_id, $expiration, 'logged_in', $token );
		$expected_id = $same_account ? 0 : self::factory()->user->create();
		$resolved_id = $same_account ? $this->user_id : $expected_id;

		// Stand in for a separate authenticator without changing core cookie validation.
		$resolve_user = function ( $user_id ) use ( $request_cookie, $explicit_validation, $cookie, $resolved_id ) {
			if ( $request_cookie ) {
				$this->assertSame( $this->user_id, $user_id );
			}

			if ( $explicit_validation ) {
				$this->assertSame( $this->user_id, wp_validate_auth_cookie( $cookie, 'logged_in' ) );
			}

			return $resolved_id;
		};

		// phpcs:disable WordPressVIPMinimum.Variables.RestrictedVariables.cache_constraints___COOKIE -- Set and restore the request cookie fixture.
		global $current_user;
		$previous_user    = $current_user;
		$previous_cookies = $_COOKIE;
		$previous_screen  = get_current_screen();
		add_filter( 'determine_current_user', $resolve_user, 30 );

		try {
			set_current_screen( 'front' );
			$_COOKIE      = $request_cookie ? [ constant( 'LOGGED_IN_COOKIE' ) => $cookie ] : [];
			$current_user = null;

			$this->assertSame( $expected_id, wp_get_current_user()->ID );
			$this->assertTrue( $sessions->verify( $token ) );
		} finally {
			remove_filter( 'determine_current_user', $resolve_user, 30 );
			set_current_screen( $previous_screen );
			$current_user = $previous_user;
			$_COOKIE      = $previous_cookies;
		}
		// phpcs:enable WordPressVIPMinimum.Variables.RestrictedVariables.cache_constraints___COOKIE
	}

	public static function separate_authenticator_cases(): array {
		return [
			'resolves the inactive account without a request cookie'   => [ false, false, true ],
			'validates an explicit cookie of the inactive account'      => [ false, true, true ],
			'resolves the inactive account presented in the request cookie' => [ true, false, true ],
			'resolves a different account than the request cookie'      => [ true, false, false ],
		];
	}

	/**
	 * Logins that set the current user directly, such as the Jetpack SSO callback, never run the
	 * resolved-user filter. The inactive account is signed out as soon as WordPress makes it the
	 * current user, without revoking its session token or refreshing its last-seen time.
	 *
	 * Runs in a separate process because an earlier test defines VIP_SECURITY_BOOST_CONFIGS without
	 * an inactive-users entry, so the module would stay in REPORT mode in the main suite process.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_directly_set_inactive_user_is_signed_out() {
		$last_seen = strtotime( '-100 days' );
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, $last_seen );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		$expiration = time() + HOUR_IN_SECONDS;
		$sessions   = WP_Session_Tokens::get_instance( $this->user_id );
		$token      = $sessions->create( $expiration );

		wp_set_current_user( $this->user_id );

		$this->assertSame( 0, wp_get_current_user()->ID );
		$this->assertTrue( $sessions->verify( $token ) );
		$this->assertSame( $last_seen, (int) get_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, true ) );
	}

	/**
	 * An active account set as the current user directly stays signed in.
	 *
	 * Runs in a separate process for the same reason as the inactive case above: the module must
	 * be in BLOCK mode for this to prove anything.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_directly_set_active_user_stays_signed_in() {
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, time() );

		wp_set_current_user( $this->user_id );

		$this->assertSame( $this->user_id, wp_get_current_user()->ID );
	}

	/**
	 * Other observers of set_current_user never see the inactive account.
	 *
	 * An observer hooked at an ordinary priority, such as the forced MFA callback at 10, must not
	 * act on an identity that is about to be dropped; it sees user 0 instead.
	 *
	 * Runs in a separate process for the same reason as the inactive case above: the module must
	 * be in BLOCK mode for this to prove anything.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_inactive_user_is_not_visible_to_set_current_user_observers() {
		$observed_user_ids = [];

		$observer = static function () use ( &$observed_user_ids ) {
			$observed_user_ids[] = get_current_user_id();
		};

		add_action( 'set_current_user', $observer );

		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-100 days' ) );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		wp_set_current_user( $this->user_id );

		remove_action( 'set_current_user', $observer );

		$this->assertSame( [ 0 ], $observed_user_ids, 'The observer should run once and see only user 0.' );
		$this->assertSame( 0, wp_get_current_user()->ID );
	}

	/**
	 * A determine_current_user callback hooked after this module's may still resolve an inactive
	 * account, overriding the rejection. The account is signed out when WordPress applies that
	 * resolution, and its session token is not revoked.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_inactive_user_resolved_after_block_filter_is_signed_out() {
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-100 days' ) );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		$expiration = time() + HOUR_IN_SECONDS;
		$sessions   = WP_Session_Tokens::get_instance( $this->user_id );
		$token      = $sessions->create( $expiration );

		// Same priority as the module's callback but hooked later, so it runs after the rejection.
		$override_block = function () {
			return $this->user_id;
		};
		add_filter( 'determine_current_user', $override_block, PHP_INT_MAX );

		global $current_user;
		$previous_user = $current_user;
		$current_user  = null;

		try {
			$this->assertSame( 0, wp_get_current_user()->ID );
			$this->assertTrue( $sessions->verify( $token ) );
		} finally {
			remove_filter( 'determine_current_user', $override_block, PHP_INT_MAX );
			$current_user = $previous_user;
		}
	}

	/**
	 * An inactive account resolved by one authenticator stays the resolved account for the
	 * authenticators after it. One of them would otherwise take the rejection as "nothing was
	 * resolved yet" and try its own credential, which changes the order WordPress tries the
	 * authenticators in. The account is signed out when WordPress applies the resolution.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_inactive_user_resolved_is_passed_on_to_later_resolvers_and_signed_out_when_set() {
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-100 days' ) );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		$active_user_id = $this->factory->user->create();

		// Stands for the authenticator that resolved the inactive account, such as the cookie validator.
		$earlier_authenticator = function () {
			return $this->user_id;
		};
		add_filter( 'determine_current_user', $earlier_authenticator, 10 );

		// Stands for an authenticator that only tries its own credential when nothing was resolved
		// yet, as wp_validate_application_password() does. Hooked after the module's callback.
		$resolved_ids        = [];
		$later_authenticator = function ( $resolved ) use ( $active_user_id, &$resolved_ids ) {
			$resolved_ids[] = $resolved;

			return $resolved ? $resolved : $active_user_id;
		};
		add_filter( 'determine_current_user', $later_authenticator, PHP_INT_MAX );

		global $current_user;
		$previous_user = $current_user;
		$current_user  = null;

		try {
			$this->assertSame( 0, wp_get_current_user()->ID, 'The inactive account stayed signed in.' );
		} finally {
			remove_filter( 'determine_current_user', $earlier_authenticator, 10 );
			remove_filter( 'determine_current_user', $later_authenticator, PHP_INT_MAX );
			$current_user = $previous_user;
		}

		$this->assertSame( [ $this->user_id ], $resolved_ids, 'The later authenticator did not see the account that was resolved.' );

		wp_delete_user( $active_user_id );
	}

	/**
	 * One request may resolve the same inactive account more than once, for example when REST
	 * authentication and the resolved-user filter both run. The blocked authentication is logged
	 * once per account.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_blocked_authentication_is_logged_once_per_request() {
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-100 days' ) );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );
		Testable_Logger::clear_entries();

		global $current_user;
		$previous_user = $current_user;
		$current_user  = null;

		try {
			$this->assertSame( 0, wp_get_current_user()->ID );
		} finally {
			$current_user = $previous_user;
		}

		// The same account is resolved and then set directly, both within the same request.
		$this->assertSame( $this->user_id, Inactive_Users::maybe_block_inactive_resolved_user( $this->user_id ), 'The resolved account was not passed on to the authenticators after it.' );
		wp_set_current_user( $this->user_id );

		$entries = Testable_Logger::get_entries();
		$this->assertCount( 1, $entries );
		$this->assertStringContainsString( 'flagged as inactive, authentication was blocked', $entries[0]['message'] );
	}

	/**
	 * The blocked authentication is logged against the account that was refused. Logging reads
	 * the current user, which would resolve it again while the resolution that logs is still
	 * running, so the account is the current user for the duration of the log entry only.
	 *
	 * Runs in a separate process for the same reason as test_directly_set_inactive_user_is_signed_out().
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_blocked_authentication_is_logged_without_resolving_the_user_again() {
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-100 days' ) );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );
		Testable_Logger::clear_entries();

		// Stand in for an authenticator that resolves the inactive account, counting how often
		// WordPress runs the authenticators.
		$resolutions = 0;
		add_filter( 'determine_current_user', function ( $current ) use ( &$resolutions ) {
			++$resolutions;

			// Give up rather than let a regression exhaust memory and kill the test run.
			if ( $resolutions > 10 ) {
				return $current;
			}

			return $this->user_id;
		} );

		global $current_user;
		$previous_user = $current_user;
		$current_user  = null;

		try {
			$this->assertSame( 0, wp_get_current_user()->ID );
		} finally {
			$current_user = $previous_user;
		}

		$this->assertSame( 1, $resolutions, 'Logging the blocked authentication resolved the user again.' );

		$entries = Testable_Logger::get_entries();
		$this->assertCount( 1, $entries );
		$this->assertStringContainsString( 'flagged as inactive, authentication was blocked', $entries[0]['message'] );
	}

	/**
	 * A password login of an inactive account is refused at the authenticate filter, before any
	 * request user is resolved. The refusal is logged against the account without resolving it,
	 * and once although the same request refuses the account again.
	 *
	 * Runs in a separate process because an earlier test defines XMLRPC_REQUEST, which makes
	 * _wp_get_current_user() return before it reaches determine_current_user, hiding a resolution.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_refused_password_login_is_logged_once_without_resolving_the_user() {
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-100 days' ) );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );
		Testable_Logger::clear_entries();

		// Counts how often WordPress runs the authenticators while the login is refused.
		$resolutions = 0;
		add_filter( 'determine_current_user', function ( $current ) use ( &$resolutions ) {
			++$resolutions;

			return $current;
		} );

		$user = get_userdata( $this->user_id );

		// No request user has been resolved at this point of a password login.
		global $current_user;
		$previous_user = $current_user;
		$current_user  = null;

		try {
			$refusal = Inactive_Users::maybe_block_inactive_user_on_authenticate( $user );
		} finally {
			$current_user = $previous_user;
		}

		$this->assertWPError( $refusal );
		$this->assertSame( 'inactive_account', $refusal->get_error_code() );
		$this->assertSame( 0, $resolutions, 'Logging the refused password login resolved the user.' );

		$this->assertWPError( Inactive_Users::maybe_block_inactive_user_on_authenticate( $user ) );

		$entries = Testable_Logger::get_entries();
		$this->assertCount( 1, $entries, 'The refused password login was logged more than once.' );
		$this->assertStringContainsString( 'flagged as inactive, login was blocked', $entries[0]['message'] );
	}

	/**
	 * wp-login.php signs on with the credentials its form posted. When they do not authenticate
	 * — here the password is empty — the cookie fallback that wp_signon() adds after the
	 * password authenticators answers with the account of a valid cookie. The refusal of an
	 * inactive account must come after that fallback: before it, the fallback signs the account
	 * on, and wp_signon() issues it a new session and fires wp_login before any request user is
	 * resolved. The session behind the cookie is not revoked, see
	 * test_cookie_session_enforces_inactivity_policy().
	 *
	 * Runs in a separate process for the same reason as test_directly_set_inactive_user_is_signed_out().
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_signon_cookie_fallback_does_not_sign_an_inactive_cookie_account_in() {
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-100 days' ) );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		// phpcs:disable WordPressVIPMinimum.Variables.RestrictedVariables.cache_constraints___COOKIE -- Set and restore the request cookie fixture.
		global $current_user;
		$previous_user    = $current_user;
		$previous_cookies = $_COOKIE;
		$previous_server  = $_SERVER;
		$expiration       = time() + HOUR_IN_SECONDS;
		$sessions         = WP_Session_Tokens::get_instance( $this->user_id );
		$token            = $sessions->create( $expiration );
		$logins           = [];
		$login_failures   = did_action( 'wp_login_failed' );

		$record_login = static function ( $user_login ) use ( &$logins ) {
			$logins[] = $user_login;
		};

		add_action( 'wp_login', $record_login );

		try {
			$_SERVER['HTTPS'] = 'off';
			// WordPress defines the cookie name at runtime; constant() keeps static analysis from looking for it.
			$_COOKIE      = [ constant( 'AUTH_COOKIE' ) => wp_generate_auth_cookie( $this->user_id, $expiration, 'auth', $token ) ];
			$current_user = null;

			// The credentials of a wp-login.php request that posted nothing, as wp_signon() receives them.
			$signon = wp_signon(
				[
					'user_login'    => '',
					'user_password' => '',
					'remember'      => false,
				]
			);

			$this->assertWPError( $signon, 'The valid cookie signed the inactive account on.' );
			$this->assertStringContainsString( 'Your account has been flagged as inactive.', $signon->get_error_message() );
			$this->assertCount( 1, $sessions->get_all(), 'Signing on issued the inactive account a new session.' );
			$this->assertSame( [], $logins, 'Signing on fired wp_login for the inactive account.' );
			$this->assertSame( $login_failures, did_action( 'wp_login_failed' ), 'Cookie fallback reached the login limiter.' );
		} finally {
			remove_action( 'wp_login', $record_login );
			$current_user = $previous_user;
			$_COOKIE      = $previous_cookies;
			$_SERVER      = $previous_server;
		}
		// phpcs:enable WordPressVIPMinimum.Variables.RestrictedVariables.cache_constraints___COOKIE
	}

	/**
	 * REST records an application password before the request user is resolved. An account that
	 * is inactive only by the time WordPress makes it the current user — here, its last activity
	 * dates from before the inactivity period once the resolution is over — is signed out at the
	 * assignment, and REST reports the inactive account rather than a request made by no user.
	 *
	 * Runs in a separate process for the same reason as test_directly_set_inactive_user_is_signed_out().
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_account_inactive_at_assignment_is_reported_to_rest_with_application_password() {
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, time() );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		$created = WP_Application_Passwords::create_new_application_password( $this->user_id, array( 'name' => 'assignment-only' ) );
		$this->assertNotWPError( $created );
		// phpcs:ignore WordPressVIPMinimum.Variables.ServerVariables.BasicAuthentication -- Simulating a Basic auth request.
		$_SERVER['PHP_AUTH_USER'] = get_userdata( $this->user_id )->user_login;
		// phpcs:ignore WordPressVIPMinimum.Variables.ServerVariables.BasicAuthentication -- Simulating a Basic auth request.
		$_SERVER['PHP_AUTH_PW'] = $created[0];

		// Core authenticates application passwords only where they are available and for API requests.
		add_filter( 'wp_is_application_passwords_available', '__return_true' );
		add_filter( 'application_password_is_api_request', '__return_true' );

		// Runs after the module's own callback at the same priority, once the resolution allowed the account.
		add_filter(
			'determine_current_user',
			function ( $user_id ) {
				update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-100 days' ) );

				return $user_id;
			},
			PHP_INT_MAX
		);

		global $current_user;
		$previous_user = $current_user;
		$current_user  = null;

		try {
			$this->assertSame( 0, wp_get_current_user()->ID, 'The account inactive at its assignment stayed signed in.' );

			$this->assertSame( $created[1]['uuid'], rest_get_authenticated_app_password(), 'Core must record the application password for the REST report to be checked.' );

			$error = apply_filters( 'rest_authentication_errors', null );
			$this->assertInstanceOf( 'WP_Error', $error, 'REST treats the request as made by no user rather than report the inactive account.' );
			$this->assertSame( 'inactive_account', $error->get_error_code() );
			$this->assertSame( 403, $error->get_error_data()['status'] );
		} finally {
			$current_user = $previous_user;
		}

		// phpcs:ignore WordPressVIPMinimum.Variables.ServerVariables.BasicAuthentication -- Simulating a Basic auth request.
		unset( $_SERVER['PHP_AUTH_USER'], $_SERVER['PHP_AUTH_PW'] );
	}

	/**
	 * The REST error of an account refused as inactive with its application password is for a
	 * request made by that account. A later step of the request may sign in another, eligible
	 * account after the refusal — Jetpack's JSON API method sets the account of its token as the
	 * current user — and the refused account's error must not be reported for that request.
	 *
	 * Runs in a separate process for the same reason as test_directly_set_inactive_user_is_signed_out().
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_rest_error_of_inactive_account_is_not_reported_for_another_account_signed_in_later() {
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, time() );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		$other_user_id = $this->factory->user->create();
		update_user_meta( $other_user_id, Inactive_Users::LAST_SEEN_META_KEY, time() );

		$created = WP_Application_Passwords::create_new_application_password( $this->user_id, array( 'name' => 'refused-later' ) );
		$this->assertNotWPError( $created );
		// phpcs:ignore WordPressVIPMinimum.Variables.ServerVariables.BasicAuthentication -- Simulating a Basic auth request.
		$_SERVER['PHP_AUTH_USER'] = get_userdata( $this->user_id )->user_login;
		// phpcs:ignore WordPressVIPMinimum.Variables.ServerVariables.BasicAuthentication -- Simulating a Basic auth request.
		$_SERVER['PHP_AUTH_PW'] = $created[0];

		add_filter( 'wp_is_application_passwords_available', '__return_true' );
		add_filter( 'application_password_is_api_request', '__return_true' );

		// Runs after the module's own callback at the same priority, and makes the account inactive
		// only once the resolution allowed it.
		add_filter(
			'determine_current_user',
			function ( $user_id ) {
				update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-100 days' ) );

				return $user_id;
			},
			PHP_INT_MAX
		);

		global $current_user;
		$previous_user = $current_user;
		$current_user  = null;

		try {
			$this->assertSame( 0, wp_get_current_user()->ID, 'The account inactive at its assignment was not signed out.' );

			$this->assertSame( $created[1]['uuid'], rest_get_authenticated_app_password(), 'Core must record the refused account\'s application password.' );

			$this->assertSame( $other_user_id, wp_set_current_user( $other_user_id )->ID, 'The other account was not signed in.' );

			$status = apply_filters( 'rest_authentication_errors', null );
			$this->assertSame( true, $status, 'The request of the account signed in later is reported as the refused account\'s.' );
		} finally {
			$current_user = $previous_user;
		}

		// phpcs:ignore WordPressVIPMinimum.Variables.ServerVariables.BasicAuthentication -- Simulating a Basic auth request.
		unset( $_SERVER['PHP_AUTH_USER'], $_SERVER['PHP_AUTH_PW'] );
	}

	/**
	 * An account denied as inactive while its request user was resolved stays denied when WordPress
	 * sets it as the current user. The inactivity depends on filters that read the request, and
	 * the account may also change while the request runs; the account here is elevated, and
	 * therefore inactive, while it is resolved and not any more when it is set, and is still
	 * signed out. The denial is the account's own: an active account set afterwards stays signed in.
	 *
	 * Runs in a separate process for the same reason as test_directly_set_inactive_user_is_signed_out().
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_account_denied_when_resolved_stays_signed_out_when_a_later_inactivity_check_passes() {
		$user_id = $this->factory->user->create( [
			'role'            => 'subscriber',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		] );
		update_user_meta( $user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );
		delete_user_meta( $user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		// Stands for an account that is elevated only for as long as the request says so.
		$request = new class() {
			/** @var bool */
			public $elevated = true;
		};
		add_filter( 'vip_security_boost_inactive_users_elevated_capabilities', static function () {
			return [ 'custom_elevated_cap' ];
		} );
		add_filter( 'user_has_cap', static function ( $allcaps ) use ( $request ) {
			if ( $request->elevated ) {
				$allcaps['custom_elevated_cap'] = true;
			}

			return $allcaps;
		} );

		// Stands for the authenticator that resolved the account.
		$authenticator = static function () use ( $user_id ) {
			return $user_id;
		};
		add_filter( 'determine_current_user', $authenticator, 10 );

		// Runs after the module's own callback at the same priority, once the resolution denied the account.
		$resolved_id  = null;
		$after_denial = function ( $resolved ) use ( $request, &$resolved_id ) {
			$resolved_id       = $resolved;
			$request->elevated = false;

			return $resolved;
		};
		add_filter( 'determine_current_user', $after_denial, PHP_INT_MAX );

		global $current_user;
		$previous_user = $current_user;
		$current_user  = null;

		try {
			$this->assertSame( 0, wp_get_current_user()->ID, 'An account that passed the inactivity check at its assignment was set as the current user although it was denied when it was resolved.' );
		} finally {
			remove_filter( 'determine_current_user', $authenticator, 10 );
			remove_filter( 'determine_current_user', $after_denial, PHP_INT_MAX );
			$current_user = $previous_user;
		}

		$this->assertSame( $user_id, $resolved_id, 'The account denied as inactive was not passed on to the later authenticators.' );

		$active_user_id = $this->factory->user->create();
		update_user_meta( $active_user_id, Inactive_Users::LAST_SEEN_META_KEY, time() );
		wp_set_current_user( $active_user_id );
		$this->assertSame( $active_user_id, get_current_user_id(), 'The denial of another account signed out an active account.' );

		wp_delete_user( $active_user_id );
		wp_delete_user( $user_id );
	}

	/**
	 * The Jetpack SSO callback signs its account in without resolving a request user first, and
	 * sets the current user only after the session cookie, wp_login and a JSON API authorization
	 * token. The login of an inactive account is rejected at the start of the callback instead,
	 * before any other observer of the action acts on the account.
	 *
	 * Runs in a separate process for the same reason as test_directly_set_inactive_user_is_signed_out().
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_jetpack_sso_login_of_inactive_user_is_rejected_before_other_observers_run() {
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-100 days' ) );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		$observed_user_ids = [];
		add_action( 'jetpack_sso_handle_login', static function ( $user ) use ( &$observed_user_ids ) {
			$observed_user_ids[] = $user->ID;
		} );

		$user = get_userdata( $this->user_id );

		try {
			// What the SSO callback does once its action returns: the session is created and the
			// account is signed in.
			do_action( 'jetpack_sso_handle_login', $user, (object) [ 'two_step_enabled' => false ] );
			do_action( 'wp_login', $user->user_login, $user );
			wp_set_current_user( $this->user_id );

			$this->fail( 'The SSO login of an inactive account was not rejected.' );
		} catch ( WPDieException $e ) {
			$this->assertStringContainsString( 'flagged as inactive', $e->getMessage() );
			$this->assertSame( 403, $e->getCode() );
		}

		$this->assertSame( [], $observed_user_ids, 'An observer acted on the inactive account before its login was rejected.' );
		$this->assertSame( 0, wp_get_current_user()->ID );
	}

	/**
	 * The SSO login of an active account proceeds as it does without this module.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_jetpack_sso_login_of_active_user_proceeds() {
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, time() );

		$observed_user_ids = [];
		$observer          = static function ( $user ) use ( &$observed_user_ids ) {
			$observed_user_ids[] = $user->ID;
		};
		add_action( 'jetpack_sso_handle_login', $observer );

		$user = get_userdata( $this->user_id );
		do_action( 'jetpack_sso_handle_login', $user, (object) [ 'two_step_enabled' => false ] );
		wp_set_current_user( $this->user_id );

		remove_action( 'jetpack_sso_handle_login', $observer );

		$this->assertSame( array( $this->user_id ), $observed_user_ids );
		$this->assertSame( $this->user_id, wp_get_current_user()->ID );
	}

	/**
	 * A capability that only a filter grants counts when the account is the current user, which
	 * is how WordPress checks capabilities. The SSO rejection must evaluate the account SSO is
	 * about to sign in the same way, or it only sees the roles of an inactive account.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_jetpack_sso_login_of_inactive_user_with_filter_granted_capability_is_rejected() {
		$user_id = $this->factory->user->create( [
			'role'            => 'subscriber',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		] );
		update_user_meta( $user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );
		delete_user_meta( $user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		add_filter( 'vip_security_boost_inactive_users_elevated_capabilities', function () {
			return [ 'custom_elevated_cap' ];
		} );

		// Grants the capability only when a current user is resolved.
		add_filter( 'user_has_cap', function ( $allcaps ) {
			if ( get_current_user_id() ) {
				$allcaps['custom_elevated_cap'] = true;
			}

			return $allcaps;
		} );

		$observed_user_ids = [];
		$observer          = static function ( $user ) use ( &$observed_user_ids ) {
			$observed_user_ids[] = $user instanceof \WP_User ? $user->ID : 0;
		};
		add_action( 'jetpack_sso_handle_login', $observer, 10, 1 );

		try {
			do_action( 'jetpack_sso_handle_login', get_userdata( $user_id ), (object) [ 'two_step_enabled' => false ] );
			$this->fail( 'The SSO login of the inactive account was not rejected.' );
		} catch ( WPDieException $e ) {
			$this->assertSame( [], $observed_user_ids, 'The rejection must stop the SSO callback before its other observers run.' );
		} finally {
			remove_action( 'jetpack_sso_handle_login', $observer );
		}

		wp_delete_user( $user_id );
	}

	/**
	 * An account that WordPress resolved and this module denied earlier in the request stays
	 * denied when Jetpack SSO signs it in later in the same request, as the current-user guard
	 * and the XML-RPC method restriction do, even if the account is eligible again by then.
	 *
	 * Runs in a separate process for the same reason as test_directly_set_inactive_user_is_signed_out().
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_jetpack_sso_login_of_account_denied_earlier_in_the_request_stays_rejected() {
		$user_id = $this->user_id;
		update_user_meta( $user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-100 days' ) );
		delete_user_meta( $user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		// Stands for the authenticator that resolves the inactive account earlier in the request.
		$authenticator = static function () use ( $user_id ) {
			return $user_id;
		};
		add_filter( 'determine_current_user', $authenticator, 10 );

		global $current_user;
		$previous_user = $current_user;
		$current_user  = null;

		try {
			$this->assertSame( 0, wp_get_current_user()->ID, 'The inactive account was not denied when it was resolved.' );

			// The account is eligible again by the time of the SSO login.
			update_user_meta( $user_id, Inactive_Users::LAST_SEEN_META_KEY, time() );

			try {
				do_action( 'jetpack_sso_handle_login', get_userdata( $user_id ), (object) [ 'two_step_enabled' => false ] );
				$this->fail( 'The SSO login of an account denied earlier in the request was not rejected.' );
			} catch ( WPDieException $e ) {
				$this->assertSame( 403, $e->getCode() );
			}
		} finally {
			remove_filter( 'determine_current_user', $authenticator, 10 );
			$current_user = $previous_user;
		}
	}

	/**
	 * A refusal made by the password login reaches the SSO login the same way: authenticate
	 * denies the verified inactive account, and SSO must keep that denial later in the request
	 * even if the account is eligible again by then.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_jetpack_sso_login_of_account_refused_by_password_login_earlier_stays_rejected() {
		$user_id = $this->user_id;
		update_user_meta( $user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-100 days' ) );
		delete_user_meta( $user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		// Model the account already resolved by WordPress during a password login.
		$user    = get_userdata( $user_id );
		$refusal = apply_filters( 'authenticate', $user, $user->user_login, 'test-password' );

		$this->assertInstanceOf( 'WP_Error', $refusal, 'The inactive account was not refused when it logged in.' );
		$this->assertSame( 'inactive_account', $refusal->get_error_code() );

		// The account is eligible again by the time of the SSO login.
		update_user_meta( $user_id, Inactive_Users::LAST_SEEN_META_KEY, time() );

		try {
			do_action( 'jetpack_sso_handle_login', get_userdata( $user_id ), (object) [ 'two_step_enabled' => false ] );
			$this->fail( 'The SSO login of an account refused earlier in the request was not rejected.' );
		} catch ( WPDieException $e ) {
			$this->assertSame( 403, $e->getCode() );
		}
	}

	/**
	 * WordPress.com disconnects an account with its own Jetpack user token, through an XML-RPC
	 * method that sets the account as the current user and acts on what wp_set_current_user()
	 * returns. The current-user guard signs an inactive account out, so Jetpack's method would
	 * act on no account: an inactive account is disconnected directly instead, without being
	 * published as the current user or left signed in. IXR_Server must be able to dispatch the
	 * method: it cannot call a closure.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_jetpack_user_disconnect_still_disconnects_inactive_user() {
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-100 days' ) );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		$observed_user_ids = [];
		add_action( 'set_current_user', static function () use ( &$observed_user_ids ) {
			$observed_user_ids[] = get_current_user_id();
		} );

		$sso     = $this->jetpack_sso_stand_in();
		$methods = $this->jetpack_xmlrpc_methods( $sso, get_userdata( $this->user_id ) );
		$server  = new IXR_Server( $methods, false, true );

		$this->assertTrue( $server->call( 'jetpack.userDisconnect', [ 123 ] ) );
		$this->assertSame( [ $this->user_id ], Jetpack_SSO_Helpers::$disconnected_user_ids, 'The inactive account was not disconnected.' );
		$this->assertSame( '', get_user_meta( $this->user_id, 'wpcom_user_id', true ), 'The inactive account is still linked to WordPress.com.' );
		$this->assertSame( '1', get_user_meta( $this->user_id, 'jetpack_force_logout', true ) );
		$this->assertSame( [], $sso->disconnected_user_ids, 'Jetpack\'s method, which changes the current user, was used for the inactive account.' );
		$this->assertNotContains( $this->user_id, $observed_user_ids, 'The inactive account was published as the current user during the disconnect.' );
		$this->assertSame( 0, wp_get_current_user()->ID, 'The inactive account stayed signed in after the disconnect.' );
	}

	/**
	 * The disconnect of an active account is untouched: Jetpack's method acts on the account,
	 * which it leaves as the current user, as it does without this module.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_jetpack_user_disconnect_of_active_user_is_unchanged() {
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, time() );

		$sso     = $this->jetpack_sso_stand_in();
		$methods = $this->jetpack_xmlrpc_methods( $sso, get_userdata( $this->user_id ) );
		$server  = new IXR_Server( $methods, false, true );

		$this->assertTrue( $server->call( 'jetpack.userDisconnect', [ 123 ] ) );
		$this->assertSame( [ $this->user_id ], $sso->disconnected_user_ids, 'Jetpack\'s method did not act on the active account.' );
		$this->assertSame( [], Jetpack_SSO_Helpers::$disconnected_user_ids, 'The active account was disconnected by this module instead of by Jetpack.' );
		$this->assertSame( $this->user_id, wp_get_current_user()->ID );
	}

	/**
	 * Disconnecting an inactive account does not touch who is signed in: an active account that
	 * was the current user when the request came in stays the current user, as Jetpack's XML-RPC
	 * login leaves the account of the user token, and the inactive account is not signed in
	 * afterwards. Nothing is put back from a copy saved earlier, which would overwrite a change
	 * of the current user made meanwhile.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_jetpack_user_disconnect_of_inactive_user_keeps_the_current_user() {
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-100 days' ) );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		$active_user_id = $this->factory->user->create();
		update_user_meta( $active_user_id, Inactive_Users::LAST_SEEN_META_KEY, time() );

		$observed_user_ids = [];
		add_action( 'set_current_user', static function () use ( &$observed_user_ids ) {
			$observed_user_ids[] = get_current_user_id();
		} );

		// Jetpack's XML-RPC login leaves the account of the user token as the current user.
		$active_user = get_userdata( $active_user_id );
		wp_set_current_user( $active_user_id );

		$sso     = $this->jetpack_sso_stand_in();
		$methods = $this->jetpack_xmlrpc_methods( $sso, $active_user );
		$server  = new IXR_Server( $methods, false, true );

		$this->assertTrue( $server->call( 'jetpack.userDisconnect', [ 123 ] ) );
		$this->assertSame( [ $this->user_id ], Jetpack_SSO_Helpers::$disconnected_user_ids, 'The inactive account was not disconnected.' );
		$this->assertSame( [], $sso->disconnected_user_ids, 'Jetpack\'s method, which changes the current user, was used for the inactive account.' );
		$this->assertNotContains( $this->user_id, $observed_user_ids, 'The inactive account was published as the current user during the disconnect.' );
		$this->assertSame( $active_user_id, wp_get_current_user()->ID, 'The disconnect of the inactive account changed who is signed in.' );

		wp_delete_user( $active_user_id );
	}

	/**
	 * Jetpack's disconnect method looks the WordPress.com user ID up a second time and acts on
	 * the account it finds then, so an account linked to the ID after this module resolved the
	 * inactive account would be disconnected instead. The inactive account resolved here is the
	 * one disconnected, and the account linked since keeps its WordPress.com link.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_jetpack_user_disconnect_acts_on_the_account_it_resolved() {
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-100 days' ) );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		// Comes to be the account linked to WordPress.com user ID 123 after the inactive account was resolved.
		$relinked_user_id = $this->factory->user->create();
		update_user_meta( $relinked_user_id, Inactive_Users::LAST_SEEN_META_KEY, time() );
		update_user_meta( $relinked_user_id, 'wpcom_user_id', 123 );

		$inactive_user_id = $this->user_id;
		$lookups          = 0;
		$relink           = function ( $found, \WP_User_Query $query ) use ( $inactive_user_id, $relinked_user_id, &$lookups ) {
			if ( 'wpcom_user_id' !== ( $query->query_vars['meta_key'] ?? null ) ) {
				return $found;
			}

			++$lookups;

			// The first lookup finds the inactive account, the next the account linked since.
			return 1 === $lookups ? [ $inactive_user_id ] : [ $relinked_user_id ];
		};
		add_filter( 'users_pre_query', $relink, 10, 2 );

		try {
			$sso     = $this->jetpack_sso_stand_in();
			$methods = $this->jetpack_xmlrpc_methods( $sso, get_userdata( $inactive_user_id ) );
			$server  = new IXR_Server( $methods, false, true );

			$this->assertTrue( $server->call( 'jetpack.userDisconnect', [ 123 ] ) );

			$this->assertGreaterThanOrEqual( 1, $lookups, 'The WordPress.com user ID was not looked up; the relink was not modelled.' );

			// What a second lookup, such as Jetpack's method makes, finds by then.
			$linked_now = get_users(
				[
					'number'     => 1,
					'meta_key'   => 'wpcom_user_id',
					'meta_value' => '123', // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Jetpack links accounts through this meta key.
				]
			);
			$this->assertSame( [ $relinked_user_id ], wp_list_pluck( $linked_now, 'ID' ), 'The relink was not modelled.' );
		} finally {
			remove_filter( 'users_pre_query', $relink, 10 );
		}

		$this->assertSame( [ $inactive_user_id ], Jetpack_SSO_Helpers::$disconnected_user_ids, 'The inactive account was not the account disconnected.' );
		$this->assertSame( '1', get_user_meta( $inactive_user_id, 'jetpack_force_logout', true ) );
		$this->assertSame( '', get_user_meta( $relinked_user_id, 'jetpack_force_logout', true ), 'The account linked since was marked as disconnected.' );
		$this->assertSame( '123', get_user_meta( $relinked_user_id, 'wpcom_user_id', true ), 'The account linked since lost its WordPress.com link.' );

		wp_delete_user( $relinked_user_id );
	}

	/**
	 * Jetpack authenticates a user token on its own and keeps the account it authenticated after
	 * the current-user guard signs it out; jetpack.updateAttachmentParent and
	 * jetpack.testAPIUserCode act on the request's arguments rather than on the current user.
	 * An inactive account's token can therefore only call the method that disconnects it.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_jetpack_xmlrpc_methods_of_inactive_user_are_limited_to_user_disconnect() {
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-100 days' ) );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		$sso     = $this->jetpack_sso_stand_in();
		$methods = $this->jetpack_xmlrpc_methods( $sso, get_userdata( $this->user_id ) );

		$this->assertSame( [ 'jetpack.userDisconnect' ], array_keys( $methods ), 'The inactive account kept methods that act on the request arguments.' );
		$this->assertSame( [ Inactive_Users::class, 'disconnect_jetpack_user' ], $methods['jetpack.userDisconnect'], 'IXR_Server cannot dispatch this disconnect method.' );

		$server = new IXR_Server( $methods, false, true );
		$error  = $server->call( 'jetpack.updateAttachmentParent', [ 1, 2 ] );

		$this->assertInstanceOf( IXR_Error::class, $error );
		$this->assertSame( -32601, $error->code );
	}

	/**
	 * A capability that only a filter grants counts when the account is the current user, which
	 * is how WordPress checks capabilities. The restriction must evaluate the account Jetpack
	 * authenticated the same way, or it only sees the roles of an inactive account.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_jetpack_xmlrpc_methods_of_inactive_user_with_filter_granted_capability_are_limited() {
		$user_id = $this->factory->user->create( [
			'role'            => 'subscriber',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		] );
		update_user_meta( $user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );
		delete_user_meta( $user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );
		update_user_meta( $user_id, 'wpcom_user_id', 456 );

		add_filter( 'vip_security_boost_inactive_users_elevated_capabilities', function () {
			return [ 'custom_elevated_cap' ];
		} );

		// Grants the capability only when a current user is resolved.
		add_filter( 'user_has_cap', function ( $allcaps ) {
			if ( get_current_user_id() ) {
				$allcaps['custom_elevated_cap'] = true;
			}

			return $allcaps;
		} );

		$sso     = $this->jetpack_sso_stand_in();
		$methods = $this->jetpack_xmlrpc_methods( $sso, get_userdata( $user_id ) );

		$this->assertSame( [ 'jetpack.userDisconnect' ], array_keys( $methods ), 'The capability filter was not consulted for the authenticated account.' );
	}

	/**
	 * An active account's user token, and a request Jetpack did not authenticate with a user
	 * token, get Jetpack's methods as they are.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_jetpack_xmlrpc_methods_of_active_user_are_unchanged() {
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, time() );

		$sso          = $this->jetpack_sso_stand_in();
		$method_names = [
			'jetpack.idcUrlValidation',
			'jetpack.testAPIUserCode',
			'jetpack.updateAttachmentParent',
			'metaWeblog.newMediaObject',
			'jetpack.userDisconnect',
		];

		$this->assertSame( $method_names, array_keys( $this->jetpack_xmlrpc_methods( $sso, get_userdata( $this->user_id ) ) ) );
		$this->assertSame( $method_names, array_keys( $this->jetpack_xmlrpc_methods( $sso ) ) );

		$server = new IXR_Server( $this->jetpack_xmlrpc_methods( $sso, get_userdata( $this->user_id ) ), false, true );

		$this->assertTrue( $server->call( 'jetpack.updateAttachmentParent', [ 1, 2 ] ) );
	}

	/**
	 * The token of an inactive account only disconnects that account: WordPress.com uses it to
	 * unlink the account, not to act on other accounts.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_jetpack_xmlrpc_user_token_of_inactive_user_only_disconnects_itself() {
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-100 days' ) );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		$other_user_id = $this->factory->user->create();
		update_user_meta( $other_user_id, 'wpcom_user_id', 456 );

		$sso     = $this->jetpack_sso_stand_in();
		$methods = $this->jetpack_xmlrpc_methods( $sso, get_userdata( $this->user_id ) );
		$server  = new IXR_Server( $methods, false, true );

		$error = $server->call( 'jetpack.userDisconnect', [ 456 ] );

		$this->assertInstanceOf( IXR_Error::class, $error );
		$this->assertSame( 403, $error->code );
		$this->assertSame( [], Jetpack_SSO_Helpers::$disconnected_user_ids, 'The inactive account disconnected another account.' );
		$this->assertSame( [], $sso->disconnected_user_ids, 'The inactive account disconnected another account through Jetpack\'s method.' );
		$this->assertSame( '', get_user_meta( $other_user_id, 'jetpack_force_logout', true ) );

		// Jetpack resolves this string to the same WordPress.com ID as the integer 123.
		$this->assertTrue( $server->call( 'jetpack.userDisconnect', [ '00123' ] ) );
		$this->assertSame( '', get_user_meta( $this->user_id, 'wpcom_user_id', true ), 'The inactive account could not disconnect itself.' );
	}

	/**
	 * A failed WordPress.com disconnect is reported to the caller and leaves the link intact.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_jetpack_xmlrpc_inactive_user_disconnect_reports_removal_failure() {
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-100 days' ) );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );
		Jetpack_SSO_Helpers::$disconnect_fails = true;

		$sso     = $this->jetpack_sso_stand_in();
		$methods = $this->jetpack_xmlrpc_methods( $sso, get_userdata( $this->user_id ) );
		$server  = new IXR_Server( $methods, false, true );

		$error = $server->call( 'jetpack.userDisconnect', [ 123 ] );

		$this->assertInstanceOf( IXR_Error::class, $error );
		$this->assertSame( 502, $error->code );
		$this->assertSame( '123', get_user_meta( $this->user_id, 'wpcom_user_id', true ) );

		Jetpack_SSO_Helpers::$disconnect_fails = false;

		$this->assertTrue( $server->call( 'jetpack.userDisconnect', [ 123 ] ) );
		$this->assertSame( '', get_user_meta( $this->user_id, 'wpcom_user_id', true ) );
	}

	/**
	 * The user token of an inactive account only disconnects that account, so the account the
	 * request names is found before Jetpack's method sees it. A request naming an account the
	 * site does not know, no account, or a malformed ID is refused rather than left to Jetpack,
	 * which would act on whatever it makes of the argument. Requests without such a token keep
	 * Jetpack's answer, see test_jetpack_xmlrpc_request_without_inactive_user_token_gets_jetpacks_answer_for_an_unresolved_target().
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_jetpack_xmlrpc_user_token_of_inactive_user_cannot_disconnect_an_unresolved_target() {
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-100 days' ) );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		$sso     = $this->jetpack_sso_stand_in();
		$methods = $this->jetpack_xmlrpc_methods( $sso, get_userdata( $this->user_id ) );
		$server  = new IXR_Server( $methods, false, true );

		// IXR_Server passes a request's single argument as that argument, so the malformed
		// request is the first of two arguments, a struct where the ID is expected.
		$unresolved_requests = [
			[ 999 ],
			[],
			[ [ 'wpcom_user_id' => 123 ], 1 ],
			// An empty ID: WordPress leaves an empty meta value out of the account lookup, which then answers with the first linked account there is.
			[ '' ],
		];

		foreach ( $unresolved_requests as $request ) {
			$error = $server->call( 'jetpack.userDisconnect', $request );

			$this->assertInstanceOf( IXR_Error::class, $error, 'The request was left to Jetpack: ' . wp_json_encode( $request ) );
			$this->assertSame( 403, $error->code );
		}

		$this->assertSame( [], Jetpack_SSO_Helpers::$disconnected_user_ids, 'An unresolved request disconnected an account.' );
		$this->assertSame( [], $sso->disconnected_user_ids, 'An unresolved request was left to Jetpack.' );
		$this->assertSame( '', get_user_meta( $this->user_id, 'jetpack_force_logout', true ) );
	}

	/**
	 * An inactive account's user token keeps its permission to disconnect only that account also
	 * when the account becomes eligible again between the method list and the method call: the
	 * account is disconnected through the local account that was already authorized, not through
	 * a second lookup of the WP.com account, which may be linked to another local account meanwhile.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_jetpack_xmlrpc_user_token_of_inactive_user_stays_scoped_after_account_becomes_active() {
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-100 days' ) );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		$sso     = $this->jetpack_sso_stand_in();
		$methods = $this->jetpack_xmlrpc_methods( $sso, get_userdata( $this->user_id ) );
		$server  = new IXR_Server( $methods, false, true );

		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, time() );

		$this->assertTrue( $server->call( 'jetpack.userDisconnect', [ 123 ] ), 'The account was not disconnected.' );
		$this->assertSame( [ $this->user_id ], Jetpack_SSO_Helpers::$disconnected_user_ids, 'The account was not disconnected through the local account that was already authorized.' );
		$this->assertSame( [], $sso->disconnected_user_ids, "Jetpack's own disconnect method ran and looked the WP.com account up again." );
		$this->assertEmpty( get_user_meta( $this->user_id, 'wpcom_user_id', true ), 'The account remains linked to the WP.com account.' );
		$this->assertSame( '1', get_user_meta( $this->user_id, 'jetpack_force_logout', true ), 'The account was not marked as logged out.' );
		$this->assertSame( 0, get_current_user_id(), 'Disconnecting the account signed it in.' );
	}

	/**
	 * Only a request authenticated with the user token of an inactive account has to name that
	 * account. Any other request naming an account the site does not know gets Jetpack's answer.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_jetpack_xmlrpc_request_without_inactive_user_token_gets_jetpacks_answer_for_an_unresolved_target() {
		$sso    = $this->jetpack_sso_stand_in();
		$server = new IXR_Server( $this->jetpack_xmlrpc_methods( $sso ), false, true );

		$this->assertFalse( $server->call( 'jetpack.userDisconnect', [ 999 ] ), 'An unresolved request without an inactive account\'s user token was refused.' );
	}

	/**
	 * Jetpack adds its unauthenticated methods to every request after the methods of a user token
	 * request were limited, among them jetpack.disconnectBlog, which the user token of an inactive
	 * account would otherwise reach. The limit is applied to them as well. The methods of an
	 * active account's user token, and of a request without a user token, are as Jetpack
	 * registers them.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_jetpack_xmlrpc_methods_added_to_every_request_are_limited_for_inactive_user_token() {
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-100 days' ) );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		$sso = $this->jetpack_sso_stand_in();

		$this->assertSame( [ 'jetpack.userDisconnect' ], array_keys( $this->jetpack_xmlrpc_server_methods( $sso, get_userdata( $this->user_id ) ) ), 'jetpack.disconnectBlog is among the methods of the inactive account\'s user token.' );

		$active_user_id = $this->factory->user->create();
		update_user_meta( $active_user_id, Inactive_Users::LAST_SEEN_META_KEY, time() );

		$method_names = array_merge( array_keys( $this->jetpack_xmlrpc_methods( $sso ) ), self::JETPACK_UNAUTHENTICATED_XMLRPC_METHODS );

		$this->assertSame( $method_names, array_keys( $this->jetpack_xmlrpc_server_methods( $sso, get_userdata( $active_user_id ) ) ), 'The methods of an active account\'s user token were limited.' );
		$this->assertSame( $method_names, array_keys( $this->jetpack_xmlrpc_server_methods( $sso ) ), 'The methods of a request without a user token were limited.' );

		wp_delete_user( $active_user_id );
	}

	/**
	 * Jetpack sets the account of a user token as the current user before building the method list.
	 * An account that the current-user guard denied there, but that a new inactivity check finds
	 * eligible, must not get the full method list: the denial made earlier in the request stands.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_jetpack_xmlrpc_methods_stay_limited_for_account_denied_when_jetpack_set_it_current() {
		update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-100 days' ) );
		delete_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );

		$sso = $this->jetpack_sso_stand_in();

		global $current_user;
		$previous_user = $current_user;

		try {
			$this->assertSame( 0, wp_set_current_user( $this->user_id )->ID, 'The inactive account was not signed out when Jetpack set it current.' );

			// The account becomes eligible after the guard denied it.
			update_user_meta( $this->user_id, Inactive_Users::LAST_SEEN_META_KEY, time() );

			$this->assertSame( [ 'jetpack.userDisconnect' ], array_keys( $this->jetpack_xmlrpc_server_methods( $sso, get_userdata( $this->user_id ) ) ), 'jetpack.disconnectBlog is among the methods of the account denied earlier.' );
		} finally {
			$current_user = $previous_user;
		}
	}

	/**
	 * IXR_Server hands a method one argument: the request's single parameter, or the array of its
	 * parameters otherwise. Jetpack's disconnect method declares that argument, and must receive
	 * it the same way when the disconnect is left to it.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_jetpack_disconnect_left_to_jetpack_receives_the_ixr_argument_as_is() {
		$recorder = new class() {
			/**
			 * The arguments of each call, in order.
			 *
			 * @var array<int, array<int, mixed>>
			 */
			public $calls = [];

			/**
			 * Records the arguments instead of disconnecting anything.
			 */
			public function xmlrpc_user_disconnect() {
				$this->calls[] = func_get_args();
			}
		};

		$methods = $this->jetpack_xmlrpc_methods( $recorder, get_userdata( $this->user_id ) );
		$this->assertArrayHasKey( 'jetpack.userDisconnect', $methods, 'The module did not take charge of the disconnect.' );

		$server = new IXR_Server( $methods, false, true );
		$server->call( 'jetpack.userDisconnect', [ 123 ] );
		$server->call( 'jetpack.userDisconnect', [] );

		$this->assertSame( [ [ 123 ], [ [] ] ], $recorder->calls, 'Jetpack\'s method did not receive the argument IXR_Server passes.' );
	}

	/**
	 * A stand-in for Jetpack's SSO class, whose jetpack.userDisconnect method is the one
	 * WordPress.com calls to unlink an account: it finds the account by its WordPress.com user ID
	 * and acts on the account wp_set_current_user() returns, recording that account instead of
	 * asking WordPress.com to delete the connection. The account of this test is linked to
	 * WordPress.com user ID 123.
	 */
	private function jetpack_sso_stand_in(): object {
		update_user_meta( $this->user_id, 'wpcom_user_id', 123 );

		return new class() {
			/**
			 * The accounts the method acted on.
			 *
			 * @var int[]
			 */
			public $disconnected_user_ids = [];

			/**
			 * @param mixed $user_id The WordPress.com user ID named by the request.
			 * @return mixed
			 */
			public function xmlrpc_user_disconnect( $user_id ) {
				$users = get_users( [
					'number'     => 1,
					'meta_key'   => 'wpcom_user_id',
					'meta_value' => (string) (int) $user_id, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Jetpack links accounts through this meta key.
				] );

				if ( ! $users ) {
					return false;
				}

				$user = wp_set_current_user( $users[0]->ID );

				update_user_meta( $user->ID, 'jetpack_force_logout', '1' );
				$this->disconnected_user_ids[] = $user->ID;

				return true;
			}
		};
	}

	/**
	 * Jetpack's XML-RPC method list, with the stand-in's disconnect method among the methods
	 * Jetpack registers for a user token, as Jetpack builds it: the list passes through
	 * jetpack_xmlrpc_methods for a user token only, so a request Jetpack authenticated with a
	 * blog token never has these methods.
	 *
	 * @param object           $sso  The stand-in for Jetpack's SSO class.
	 * @param \WP_User|boolean $user The account Jetpack's user token authenticated, or false.
	 * @return array<string, callable>
	 */
	private function jetpack_xmlrpc_methods( object $sso, $user = false ) {
		$methods = [
			'jetpack.idcUrlValidation'       => '__return_true',
			'jetpack.testAPIUserCode'        => '__return_true',
			'jetpack.updateAttachmentParent' => '__return_true',
			'metaWeblog.newMediaObject'      => '__return_true',
			'jetpack.userDisconnect'         => [ $sso, 'xmlrpc_user_disconnect' ],
		];

		if ( ! $user instanceof \WP_User ) {
			return $methods;
		}

		return apply_filters( 'jetpack_xmlrpc_methods', $methods, [], $user );
	}

	/**
	 * The methods Jetpack's XML-RPC server dispatches, built as Jetpack builds them: the methods
	 * of a user token request pass through jetpack_xmlrpc_methods first, then the methods of every
	 * request pass through jetpack_xmlrpc_unauthenticated_methods, where Jetpack adds the methods
	 * that need no user token, among them jetpack.disconnectBlog.
	 *
	 * @param object           $sso  The stand-in for Jetpack's SSO class.
	 * @param \WP_User|boolean $user The account Jetpack's user token authenticated, or false.
	 * @return array<string, callable>
	 */
	private function jetpack_xmlrpc_server_methods( object $sso, $user = false ) {
		$add_unauthenticated_methods = function ( array $methods ) {
			return array_merge( $methods, array_fill_keys( self::JETPACK_UNAUTHENTICATED_XMLRPC_METHODS, '__return_true' ) );
		};

		add_filter( 'jetpack_xmlrpc_unauthenticated_methods', $add_unauthenticated_methods );

		try {
			return apply_filters( 'jetpack_xmlrpc_unauthenticated_methods', $this->jetpack_xmlrpc_methods( $sso, $user ), [], $user );
		} finally {
			remove_filter( 'jetpack_xmlrpc_unauthenticated_methods', $add_unauthenticated_methods );
		}
	}

	/**
	 * An inactive user authenticating with an application password gets a 403 instead of
	 * recursing until the request runs out of memory.
	 *
	 * Runs in a separate process because an earlier test defines XMLRPC_REQUEST, which makes
	 * _wp_get_current_user() return before it reaches determine_current_user.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_app_password_auth_does_not_recurse_when_map_meta_cap_resolves_current_user() {
		$user_id = $this->factory->user->create([
			'role'            => 'administrator',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		]);
		update_user_meta( $user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );
		delete_user_meta( $user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );
		$user = new WP_User( $user_id );

		add_filter( 'wp_is_application_passwords_available', '__return_true' );

		// Counts how many times the inactivity check ran.
		$capability_checks = 0;
		add_filter( 'vip_security_boost_inactive_users_elevated_capabilities', function () use ( &$capability_checks ) {
			++$capability_checks;

			return [ 'manage_options' ];
		} );

		// A plugin that reads the current user from a map_meta_cap callback.
		add_filter( 'map_meta_cap', function ( $caps ) {
			wp_get_current_user();

			return $caps;
		} );

		// Stand in for wp_validate_application_password(), which checks availability every
		// time WordPress determines the current user.
		$determine_calls = 0;
		add_filter( 'determine_current_user', function ( $current ) use ( $user, &$determine_calls ) {
			++$determine_calls;

			// Give up rather than let a regression exhaust memory and kill the test run.
			if ( $determine_calls > 10 ) {
				return $current;
			}

			return wp_is_application_passwords_available_for_user( $user ) ? $user->ID : $current;
		} );

		global $current_user;
		$current_user = null;

		$resolved = wp_get_current_user();

		$this->assertSame( 1, $determine_calls, 'Current user resolution should not be re-entered at all' );
		$this->assertSame( 1, $capability_checks, 'The inactivity check should run once' );
		$this->assertSame( 0, $resolved->ID, 'An inactive user should not be authenticated' );

		// Core turns the blocked availability check into a generic 401 on
		// rest_authentication_errors. Ours runs last and replaces it with the inactive
		// account error, so the caller gets a 403 saying why.
		$core_error = new WP_Error(
			'application_passwords_disabled_for_user',
			'Application passwords are not available for your account.',
			[ 'status' => 401 ]
		);

		$error = Inactive_Users::maybe_return_error_on_rest_auth( $core_error );
		$this->assertInstanceOf( 'WP_Error', $error );
		$this->assertSame( 'inactive_account', $error->get_error_code() );
		$this->assertSame( 403, $error->get_error_data()['status'] );

		Inactive_Users::maybe_block_inactive_user_on_app_password_auth( true, $user );
		$this->assertSame( 2, $capability_checks, 'Guard should be released after the check completes' );

		wp_delete_user( $user_id );
	}

	/**
	 * An active user's application password request emits no failed-authentication events.
	 *
	 * A guard that answers false makes core fire application_password_failed_authentication,
	 * and a lockout plugin counting it would throttle a client whose requests succeed.
	 *
	 * Runs in a separate process because an earlier test defines XMLRPC_REQUEST, which makes
	 * _wp_get_current_user() return before it reaches determine_current_user.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_review_active_user_app_password_auth_fires_no_failed_auth_action() {
		$user_id = $this->factory->user->create([
			'role'            => 'administrator',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		]);
		// Active: seen just now.
		update_user_meta( $user_id, Inactive_Users::LAST_SEEN_META_KEY, time() );
		$user = new WP_User( $user_id );

		add_filter( 'wp_is_application_passwords_available', '__return_true' );
		add_filter( 'application_password_is_api_request', '__return_true' );

		add_filter( 'vip_security_boost_inactive_users_elevated_capabilities', function () {
			return [ 'manage_options' ];
		} );

		// A plugin that reads the current user from a map_meta_cap callback.
		add_filter( 'map_meta_cap', function ( $caps ) {
			wp_get_current_user();

			return $caps;
		} );

		$failed_auth_events = 0;
		add_action( 'application_password_failed_authentication', function () use ( &$failed_auth_events ) {
			++$failed_auth_events;
		} );

		$created = WP_Application_Passwords::create_new_application_password( $user_id, array( 'name' => 'review-repro' ) );
		$this->assertNotWPError( $created );
		// phpcs:ignore WordPressVIPMinimum.Variables.ServerVariables.BasicAuthentication -- Simulating a Basic auth request.
		$_SERVER['PHP_AUTH_USER'] = $user->user_login;
		// phpcs:ignore WordPressVIPMinimum.Variables.ServerVariables.BasicAuthentication -- Simulating a Basic auth request.
		$_SERVER['PHP_AUTH_PW'] = $created[0];

		global $current_user;
		$current_user = null;

		$resolved = wp_get_current_user();

		$this->assertSame( $user_id, $resolved->ID, 'The active user should authenticate' );
		$this->assertSame( 0, $failed_auth_events, 'A successful request should not emit failed-authentication events' );

		// phpcs:ignore WordPressVIPMinimum.Variables.ServerVariables.BasicAuthentication -- Simulating a Basic auth request.
		unset( $_SERVER['PHP_AUTH_USER'], $_SERVER['PHP_AUTH_PW'] );
		wp_delete_user( $user_id );
	}

	/**
	 * An inactive user stays blocked when the elevated capability is granted only by a
	 * callback that reads the current user.
	 *
	 * During resolution the current user reads as 0, so the grant does not apply and the
	 * account would look unprivileged and authenticate. Roles are checked instead.
	 *
	 * Runs in a separate process because an earlier test defines XMLRPC_REQUEST, which makes
	 * _wp_get_current_user() return before it reaches determine_current_user.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_review_inactive_user_with_dynamic_cap_grant_is_still_blocked() {
		$user_id = $this->factory->user->create([
			'role'            => 'administrator',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		]);
		update_user_meta( $user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );
		delete_user_meta( $user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );
		$user = new WP_User( $user_id );

		add_filter( 'wp_is_application_passwords_available', '__return_true' );
		add_filter( 'application_password_is_api_request', '__return_true' );

		// The elevated capability exists only via the dynamic grant below.
		add_filter( 'vip_security_boost_inactive_users_elevated_capabilities', function () {
			return [ 'custom_elevated_cap' ];
		} );

		// Grants the capability only when a current user is resolved.
		// get_current_user_id() also re-enters user resolution.
		add_filter( 'user_has_cap', function ( $allcaps ) {
			if ( get_current_user_id() ) {
				$allcaps['custom_elevated_cap'] = true;
			}

			return $allcaps;
		} );

		$created = WP_Application_Passwords::create_new_application_password( $user_id, array( 'name' => 'review-repro' ) );
		$this->assertNotWPError( $created );
		// phpcs:ignore WordPressVIPMinimum.Variables.ServerVariables.BasicAuthentication -- Simulating a Basic auth request.
		$_SERVER['PHP_AUTH_USER'] = $user->user_login;
		// phpcs:ignore WordPressVIPMinimum.Variables.ServerVariables.BasicAuthentication -- Simulating a Basic auth request.
		$_SERVER['PHP_AUTH_PW'] = $created[0];

		global $current_user;
		$current_user = null;

		$resolved = wp_get_current_user();

		$this->assertSame( 0, $resolved->ID, 'An inactive user should not be authenticated' );

		// phpcs:ignore WordPressVIPMinimum.Variables.ServerVariables.BasicAuthentication -- Simulating a Basic auth request.
		unset( $_SERVER['PHP_AUTH_USER'], $_SERVER['PHP_AUTH_PW'] );
		wp_delete_user( $user_id );
	}

	/**
	 * An inactive user whose elevated capability comes only from a filter is rejected when the
	 * request user is resolved, even when they hold none of the configured roles.
	 *
	 * This test runs on a subscriber, so the role fallback cannot catch them while the
	 * application password check runs, which cannot see filter-granted capabilities. The final
	 * user resolution check can: the candidate is exposed to capability filters there, so the
	 * user never authenticates, and the REST request is still refused with a 403.
	 *
	 * Runs in a separate process because an earlier test defines XMLRPC_REQUEST, which makes
	 * _wp_get_current_user() return before it reaches determine_current_user.
	 *
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_app_password_auth_blocks_inactive_user_whose_elevated_capability_is_only_filter_granted() {
		$user_id   = $this->factory->user->create([
			'role'            => 'subscriber',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		]);
		$last_seen = strtotime( '-91 days' );
		update_user_meta( $user_id, Inactive_Users::LAST_SEEN_META_KEY, $last_seen );
		delete_user_meta( $user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );
		$user = new WP_User( $user_id );

		add_filter( 'wp_is_application_passwords_available', '__return_true' );
		add_filter( 'application_password_is_api_request', '__return_true' );

		add_filter( 'vip_security_boost_inactive_users_elevated_capabilities', function () {
			return [ 'custom_elevated_cap' ];
		} );

		// Grants the capability only when a current user is resolved.
		add_filter( 'user_has_cap', function ( $allcaps ) {
			if ( get_current_user_id() ) {
				$allcaps['custom_elevated_cap'] = true;
			}

			return $allcaps;
		} );

		// Sanity check: with the user as the current user, the grant applies and the user is inactive.
		// The user is exposed directly, because wp_set_current_user() signs an inactive user out.
		global $current_user;
		$current_user = $user;
		// phpcs:ignore WordPress.WP.Capabilities.Unknown -- Granted by the user_has_cap filter above.
		$this->assertTrue( user_can( $user, 'custom_elevated_cap' ), 'The grant should apply to a logged-in user' );
		$this->assertTrue( Inactive_Users::is_considered_inactive( $user_id ), 'The user should be considered inactive once logged in' );
		$current_user = null;

		$created = WP_Application_Passwords::create_new_application_password( $user_id, array( 'name' => 'filter-only-grant' ) );
		$this->assertNotWPError( $created );
		// phpcs:ignore WordPressVIPMinimum.Variables.ServerVariables.BasicAuthentication -- Simulating a Basic auth request.
		$_SERVER['PHP_AUTH_USER'] = $user->user_login;
		// phpcs:ignore WordPressVIPMinimum.Variables.ServerVariables.BasicAuthentication -- Simulating a Basic auth request.
		$_SERVER['PHP_AUTH_PW'] = $created[0];

		$current_user = null;

		$resolved = wp_get_current_user();

		$this->assertSame( 0, $resolved->ID, 'The filter-granted capability is visible at resolution, so the inactive user does not authenticate' );
		// Core records the application password before the user is resolved.
		$this->assertSame( $created[1]['uuid'], rest_get_authenticated_app_password() );
		$this->assertSame( $last_seen, (int) get_user_meta( $user_id, Inactive_Users::LAST_SEEN_META_KEY, true ), 'Authenticating must not record activity for a blocked user' );

		$error = apply_filters( 'rest_authentication_errors', null );
		$this->assertInstanceOf( 'WP_Error', $error );
		$this->assertSame( 'inactive_account', $error->get_error_code() );
		$this->assertSame( 403, $error->get_error_data()['status'] );

		// phpcs:ignore WordPressVIPMinimum.Variables.ServerVariables.BasicAuthentication -- Simulating a Basic auth request.
		unset( $_SERVER['PHP_AUTH_USER'], $_SERVER['PHP_AUTH_PW'] );
		wp_delete_user( $user_id );
	}

	/**
	 * A password login is checked while the request is made by no user, and whether the account is
	 * elevated is decided by capability filters that may read the current user. The account is
	 * exposed to them for the check only, as it is when the request user is resolved. Otherwise the
	 * login of an inactive account is not refused there and proceeds to a session and wp_login.
	 */
	public function test_password_login_of_user_whose_elevated_capability_is_only_filter_granted_is_rejected() {
		$user_id = $this->factory->user->create([
			'role'            => 'subscriber',
			'user_registered' => gmdate( 'Y-m-d H:i:s', strtotime( '-100 days' ) ),
		]);
		update_user_meta( $user_id, Inactive_Users::LAST_SEEN_META_KEY, strtotime( '-91 days' ) );
		delete_user_meta( $user_id, Inactive_Users::LAST_SEEN_IGNORE_INACTIVITY_CHECK_UNTIL_META_KEY );
		$user = new WP_User( $user_id );

		$elevated_capabilities_filter = static function () {
			return [ 'custom_elevated_cap' ];
		};
		add_filter( 'vip_security_boost_inactive_users_elevated_capabilities', $elevated_capabilities_filter );

		// Grants the capability only when the account is the current user.
		$grant_filter = static function ( $allcaps ) {
			if ( get_current_user_id() ) {
				$allcaps['custom_elevated_cap'] = true;
			}

			return $allcaps;
		};
		add_filter( 'user_has_cap', $grant_filter );

		// Sanity check: the grant makes the account inactive once it acts as the current user.
		global $current_user;
		$current_user = $user;
		// phpcs:ignore WordPress.WP.Capabilities.Unknown -- Granted by the user_has_cap filter above.
		$this->assertTrue( user_can( $user, 'custom_elevated_cap' ), 'The grant should apply to the account acting as the current user' );
		$this->assertTrue( Inactive_Users::is_considered_inactive( $user_id ), 'The account should be considered inactive once it acts as the current user' );

		// A password login is checked while the request is made by no user.
		$current_user = null;

		$authenticated = Inactive_Users::maybe_block_inactive_user_on_authenticate( $user );

		remove_filter( 'vip_security_boost_inactive_users_elevated_capabilities', $elevated_capabilities_filter );
		remove_filter( 'user_has_cap', $grant_filter );

		$this->assertWPError( $authenticated, 'The password login of the inactive account was not refused' );
		$this->assertSame( 'inactive_account', $authenticated->get_error_code() );

		wp_delete_user( $user_id );
	}
}
