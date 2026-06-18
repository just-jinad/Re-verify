<?php
/**
 * The base configuration for WordPress
 *
 * The wp-config.php creation script uses this file during the installation.
 * You don't have to use the web site, you can copy this file to "wp-config.php"
 * and fill in the values.
 *
 * This file contains the following configurations:
 *
 * * Database settings
 * * Secret keys
 * * Database table prefix
 * * Localized language
 * * ABSPATH
 *
 * @link https://wordpress.org/support/article/editing-wp-config-php/
 *
 * @package WordPress
 */

// ** Database settings - You can get this info from your web host ** //
/** The name of the database for WordPress */
define( 'DB_NAME', 'local' );

/** Database username */
define( 'DB_USER', 'root' );

/** Database password */
define( 'DB_PASSWORD', 'root' );

/** Database hostname */
define( 'DB_HOST', 'localhost' );

/** Database charset to use in creating database tables. */
define( 'DB_CHARSET', 'utf8' );

/** The database collate type. Don't change this if in doubt. */
define( 'DB_COLLATE', '' );

/**#@+
 * Authentication unique keys and salts.
 *
 * Change these to different unique phrases! You can generate these using
 * the {@link https://api.wordpress.org/secret-key/1.1/salt/ WordPress.org secret-key service}.
 *
 * You can change these at any point in time to invalidate all existing cookies.
 * This will force all users to have to log in again.
 *
 * @since 2.6.0
 */
define( 'AUTH_KEY',          '.0evg_/@{fS*|B^ZB8D}]_8dG2pyM{[,|)$$BzDc7@$_jYJ-j`*CTAIVYig/O_ZK' );
define( 'SECURE_AUTH_KEY',   'BR9BR=vFp:NyJHk3^ek)mhw}odolTrov9_;xG[IV#3W+|;LmYWplJ9z->Wl:_wjJ' );
define( 'LOGGED_IN_KEY',     '&^/[[1g)CW@=WhTg|AcV+$%i>[$CMn !JJ,?t4&i df#FQ!<%Zy=-iG!7HL}13JQ' );
define( 'NONCE_KEY',         '$(Plu-TJgI/do&?~5KWQ(|llU$c-e }f87rw-C+TaCXTV-kD[f=IM+p8J-8ta 3l' );
define( 'AUTH_SALT',         '<J7G3wm1B6}vDsZMgkXs3LoPSy0_ M7A|-Huny9%,NX$jh<:POO6a?9LAT:n=uq_' );
define( 'SECURE_AUTH_SALT',  'df2n3kLlyi>*&HRP$-Z~j%(Omfo@f)j,/&.OP;+>cDUP@V/?m=cx6cyim;5mY*73' );
define( 'LOGGED_IN_SALT',    '{V@DBi^LP6BlEs5lRe)#Dh_y|}fhVC(~P)UOF)^irHV-&pLfmi!o~)_W%%Y%>6ox' );
define( 'NONCE_SALT',        'hx1HORR87&7_fE |~s]%NIFTA$|k*_67Xi(@UbC%v5>-}t}b59&!9bf=juV.2;;|' );
define( 'WP_CACHE_KEY_SALT', 'HitnQ%o{LB|*]5{WJ?MY_-c5hv]8opCg=6at8;5PjydpYD+cbBRvu(@@~TPBzY],' );
define( 'RE_VERIFY_HMAC_SECRET', 'b1e91d5ccf1ec351543a90a45a3034f888374386e9bf8670daa66afa40f111f6' );



/**#@-*/

/**
 * WordPress database table prefix.
 *
 * You can have multiple installations in one database if you give each
 * a unique prefix. Only numbers, letters, and underscores please!
 */
$table_prefix = 'wp_';


/* Add any custom values between this line and the "stop editing" line. */



/**
 * For developers: WordPress debugging mode.
 *
 * Change this to true to enable the display of notices during development.
 * It is strongly recommended that plugin and theme developers use WP_DEBUG
 * in their development environments.
 *
 * For information on other constants that can be used for debugging,
 * visit the documentation.
 *
 * @link https://wordpress.org/support/article/debugging-in-wordpress/
 */
if ( ! defined( 'WP_DEBUG' ) ) {
	define( 'WP_DEBUG', false );
}

define( 'WP_ENVIRONMENT_TYPE', 'local' );
/* That's all, stop editing! Happy publishing. */

/** Absolute path to the WordPress directory. */
if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', __DIR__ . '/' );
}

/** Sets up WordPress vars and included files. */
require_once ABSPATH . 'wp-settings.php';
