<?php
/**
 * Mock for Jetpack's SSO Helpers class used in tests
 */

namespace Automattic\Jetpack\Connection\SSO;

if ( ! class_exists( '\Automattic\Jetpack\Connection\SSO\Helpers' ) ) {
	class Helpers {
		/**
		 * The accounts whose WordPress.com connection was deleted.
		 *
		 * @var int[]
		 */
		public static $disconnected_user_ids = [];

		/**
		 * Whether WordPress.com rejects the removal before local SSO data is deleted.
		 *
		 * @var bool
		 */
		public static $disconnect_fails = false;

		/**
		 * Jetpack asks WordPress.com to delete the connection of the account, then forgets the
		 * WordPress.com user ID and profile it stored for the account. WordPress.com is not
		 * reached here: the account is recorded and its WordPress.com user ID is forgotten.
		 *
		 * @param int $user_id The account to disconnect.
		 * @return bool
		 */
		public static function delete_connection_for_user( $user_id ) {
			if ( self::$disconnect_fails ) {
				return false;
			}

			self::$disconnected_user_ids[] = $user_id;

			delete_user_meta( $user_id, 'wpcom_user_id' );
			delete_user_meta( $user_id, 'wpcom_user_data' );

			return true;
		}

		public static function reset_mock() {
			self::$disconnected_user_ids = [];
			self::$disconnect_fails      = false;
		}
	}
}
