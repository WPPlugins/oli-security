<?php
/**
 * File change detection.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Chunked hash scan of core, plugins, themes, mu-plugins, drop-ins, executable files in
 * uploads and wp-config.php.
 *
 * Two tables:
 * - `olisec_files` is the approved baseline. The first scan records files already on disk
 *   and sends no alert, except executable files in uploads that are not a comment-only
 *   index.php or a deny-only .htaccess: those are findings. The option
 *   `olisec_baseline_initialized` is set once that baseline exists and is not removed
 *   when the table is emptied. A later scan that finds the table empty sends a
 *   "baseline recreated" alert and leaves the non-trivial upload executables as
 *   open findings until an administrator accepts them.
 *   The baseline also changes for unchanged files, for those benign protection files in
 *   executable-only folders, after WordPress installs/updates/deletions (rebaseline of
 *   the package's own paths, see rebaseline()) and when an administrator accepts findings.
 * - `olisec_file_changes` holds findings (added, modified, removed, core checksum
 *   mismatch). A finding stays open, scan after scan, until it is accepted or the file
 *   matches the baseline again. Each finding is emailed once (again if it changes).
 */
class Olisec_File_Scanner {

	const STATE = 'olisec_scan_state';
	const LOCK  = 'olisec_scan_lock';
	const LAST  = 'olisec_last_scan';

	/**
	 * Set once a baseline has been written. Not deleted with the baseline table, so a
	 * wiped table cannot silently absorb upload executables.
	 */
	const BASELINE_INITIALIZED = 'olisec_baseline_initialized';

	/**
	 * Directory entries read per step.
	 */
	const CHUNK = 250;

	/**
	 * Findings listed per change type in the alert email.
	 */
	const EMAIL_LIMIT = 50;

	/**
	 * Paths kept in the summary for incomplete scans (counts are always complete).
	 */
	const MAX_LISTED = 20;

	/**
	 * Largest index.php or .htaccess whose content is inspected for a benign
	 * protection file. Anything larger is treated as suspicious and is not read.
	 */
	const BENIGN_MAX_BYTES = 4096;

	/**
	 * Change types, in display order.
	 */
	const TYPES = array( 'installed', 'added', 'modified', 'removed', 'core' );

	/**
	 * Hashes of files that differed from the baseline just before an update
	 * (relative path => hash), filled by on_pre_download().
	 *
	 * @var array<string, string>
	 */
	private static $snapshots = array();

	/**
	 * Package URL or file of the last download in this request (upgrader_pre_download).
	 *
	 * @var string
	 */
	private static $last_package = '';

	/**
	 * Plugin and theme directory names that existed before the current upgrader run.
	 *
	 * Null until upgrader_pre_install runs.
	 *
	 * @var string[]|null
	 */
	private static $installed_slugs = null;

	/**
	 * Updates downloaded from outside wordpress.org in this request (what => source).
	 *
	 * @var array<string, string>
	 */
	private static $offsite_updates = array();

	/**
	 * Paths rebaselined during this request.
	 *
	 * @var array<string, bool>
	 */
	private static $rebaselined = array();

	/**
	 * Cached area directories.
	 *
	 * @var array<string, string>|null
	 */
	private static $area_dirs = null;

	/**
	 * Compiled exclude patterns, keyed by the pattern list they come from.
	 *
	 * @var array{key: string, regexes: string[]}|null
	 */
	private static $exclude_regexes = null;

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function init() {
		add_action( 'olisec_scan_start', array( __CLASS__, 'cron_start' ) );
		add_action( 'olisec_scan_batch', array( __CLASS__, 'cron_batch' ) );
		add_filter( 'upgrader_pre_download', array( __CLASS__, 'on_pre_download' ), 10, 4 );
		add_filter( 'upgrader_pre_install', array( __CLASS__, 'note_installed_packages' ), 10, 2 );
		add_action( 'upgrader_process_complete', array( __CLASS__, 'on_upgrader_complete' ), 5, 2 );
		add_action( 'automatic_updates_complete', array( __CLASS__, 'on_automatic_updates_complete' ) );
		add_action( 'deleted_plugin', array( __CLASS__, 'on_deleted_plugin' ), 10, 2 );
		add_action( 'deleted_theme', array( __CLASS__, 'on_deleted_theme' ), 10, 2 );
		add_action( '_core_updated_successfully', array( __CLASS__, 'on_core_updated' ) );
	}

	/*
	 * ------------------------------------------------------------------
	 * Paths.
	 * ------------------------------------------------------------------
	 */

	/**
	 * Path relative to the WordPress core directory when inside it, absolute (normalised) otherwise.
	 *
	 * @param string $path Absolute path.
	 * @return string
	 */
	public static function rel_path( $path ) {
		$path = untrailingslashit( wp_normalize_path( $path ) );
		$base = Olisec_Paths::root();
		if ( 0 === strpos( $path . '/', $base ) ) {
			return (string) substr( $path, strlen( $base ) );
		}
		return $path;
	}

	/**
	 * Absolute path of a relative path.
	 *
	 * @param string $rel Path as stored.
	 * @return string
	 */
	public static function abs_path( $rel ) {
		return path_is_absolute( $rel ) ? $rel : Olisec_Paths::root() . $rel;
	}

	/**
	 * Path of wp-config.php, if found.
	 *
	 * @return string
	 */
	public static function config_path() {
		return Olisec_Paths::config_path();
	}

	/**
	 * Uploads base directory (not created when missing).
	 *
	 * @return string
	 */
	public static function uploads_dir() {
		$uploads = wp_upload_dir( null, false );
		return empty( $uploads['basedir'] ) ? '' : untrailingslashit( wp_normalize_path( $uploads['basedir'] ) );
	}

	/**
	 * Theme directories.
	 *
	 * @return string[]
	 */
	private static function theme_dirs() {
		global $wp_theme_directories;
		$dirs = ! empty( $wp_theme_directories ) ? (array) $wp_theme_directories : array( get_theme_root() );
		return array_values( array_unique( array_map( 'untrailingslashit', array_map( 'wp_normalize_path', $dirs ) ) ) );
	}

	/**
	 * Scan roots according to settings.
	 *
	 * Modes: `all` hashes every file; `exec` only looks at executable files (see
	 * is_executable_path()). `mode` applies to the files directly in the root, `children`
	 * to its subdirectories. The whole WordPress folder and the whole wp-content folder are
	 * walked: known areas (core, plugins, themes, must-use plugins) in `all` mode,
	 * everything else (web-root subfolders, uploads, languages, cache and unknown folders)
	 * in `exec` mode, so a script dropped anywhere is reported. Directories that are roots
	 * of their own are not walked twice.
	 *
	 * @return array<int, array{path: string, recursive: bool, mode: string, children: string}>
	 */
	public static function roots() {
		$roots = array();
		$add   = static function ( $path, $recursive, $mode = 'all', $children = null ) use ( &$roots ) {
			$roots[] = array(
				'path'      => $path,
				'recursive' => $recursive,
				'mode'      => $mode,
				'children'  => null === $children ? $mode : $children,
			);
		};

		if ( Olisec_Settings::get( 'scan_core' ) ) {
			$add( Olisec_Paths::root(), true, 'all', 'exec' );
			$add( Olisec_Paths::admin_dir(), true );
			$add( Olisec_Paths::includes_dir(), true );
		}
		if ( Olisec_Settings::get( 'scan_plugins' ) ) {
			$add( Olisec_Paths::plugins_dir(), true );
		}
		if ( Olisec_Settings::get( 'scan_themes' ) ) {
			foreach ( self::theme_dirs() as $dir ) {
				$add( $dir, true );
			}
		}
		// Kept even when the directory does not exist yet: files created later are reported.
		if ( Olisec_Settings::get( 'scan_mu_plugins' ) ) {
			$add( Olisec_Paths::mu_plugins_dir(), true );
		}
		if ( Olisec_Settings::get( 'scan_dropins' ) ) {
			$add( Olisec_Paths::content_dir(), true, 'exec' );
		}
		$uploads = self::uploads_dir();
		if ( Olisec_Settings::get( 'scan_uploads' ) && '' !== $uploads ) {
			$add( $uploads, true, 'exec' );
		}
		$config = self::config_path();
		if ( Olisec_Settings::get( 'scan_config' ) && '' !== $config ) {
			$add( $config, false );
		}

		/**
		 * Filters the scan roots.
		 *
		 * @param array $roots List of [ 'path' => string, 'recursive' => bool, 'mode' => 'all'|'exec', 'children' => 'all'|'exec' ].
		 */
		$roots = (array) apply_filters( 'olisec_scan_roots', $roots );

		// Roots that no longer exist are kept so that their files are reported as removed.
		$clean = array();
		foreach ( $roots as $root ) {
			if ( isset( $root['path'] ) && is_string( $root['path'] ) && '' !== $root['path'] ) {
				$mode    = isset( $root['mode'] ) && 'exec' === $root['mode'] ? 'exec' : 'all';
				$clean[] = array(
					'path'      => untrailingslashit( wp_normalize_path( $root['path'] ) ),
					'recursive' => ! empty( $root['recursive'] ),
					'mode'      => $mode,
					'children'  => isset( $root['children'] ) && in_array( $root['children'], array( 'all', 'exec' ), true ) ? $root['children'] : $mode,
				);
			}
		}
		return $clean;
	}

	/**
	 * Directories never entered while walking a parent root: the roots themselves (walked
	 * once, with their own mode) and the standard areas, so that an area turned off in
	 * the settings is not scanned through its parent.
	 *
	 * @param array $roots Roots from roots().
	 * @return string[] Absolute paths.
	 */
	public static function skip_dirs( array $roots ) {
		$dirs = array( Olisec_Paths::admin_dir(), Olisec_Paths::includes_dir(), Olisec_Paths::plugins_dir(), Olisec_Paths::mu_plugins_dir(), Olisec_Paths::content_dir(), self::uploads_dir() );
		$dirs = array_merge( $dirs, self::theme_dirs(), wp_list_pluck( $roots, 'path' ) );
		$dirs = array_map( 'untrailingslashit', array_map( 'wp_normalize_path', array_filter( $dirs ) ) );
		return array_values( array_diff( array_unique( $dirs ), array( untrailingslashit( Olisec_Paths::root() ) ) ) );
	}

	/**
	 * Effective exclude patterns.
	 *
	 * @return string[]
	 */
	public static function exclude_patterns() {
		/**
		 * Filters the exclude patterns: folders relative to the WordPress folder, `*`
		 * within one folder name, `**` across folders. Executable files inside excluded
		 * folders are still checked.
		 *
		 * @param string[] $patterns Patterns.
		 */
		$patterns = (array) apply_filters( 'olisec_scan_excludes', (array) Olisec_Settings::get( 'scan_excludes' ) );
		$clean    = array();
		foreach ( $patterns as $pattern ) {
			$pattern = trim( wp_normalize_path( (string) $pattern ), '/ ' );
			if ( '' !== $pattern ) {
				$clean[] = $pattern;
			}
		}
		return array_values( array_unique( $clean ) );
	}

	/**
	 * Anchored regular expression for an exclude pattern.
	 *
	 * @param string $pattern Pattern.
	 * @return string
	 */
	public static function pattern_regex( $pattern ) {
		$regex  = '';
		$length = strlen( $pattern );
		for ( $i = 0; $i < $length; $i++ ) {
			$char = $pattern[ $i ];
			if ( '*' === $char && '*' === substr( $pattern, $i + 1, 1 ) ) {
				if ( '/' === substr( $pattern, $i + 2, 1 ) ) {
					$regex .= '(?:[^/]+/)*';
					$i     += 2;
				} else {
					$regex .= '.*';
					++$i;
				}
			} elseif ( '*' === $char ) {
				$regex .= '[^/]*';
			} elseif ( '?' === $char ) {
				$regex .= '[^/]';
			} else {
				$regex .= preg_quote( $char, '#' );
			}
		}
		return '#^' . $regex . '$#';
	}

	/**
	 * Whether a directory matches an exclude pattern itself (not through a parent).
	 *
	 * @param string $rel_dir Directory, relative to the WordPress core directory.
	 * @return bool
	 */
	private static function dir_matches_exclude( $rel_dir ) {
		$patterns = self::exclude_patterns();
		$key      = implode( "\n", $patterns );
		if ( null === self::$exclude_regexes || self::$exclude_regexes['key'] !== $key ) {
			self::$exclude_regexes = array(
				'key'     => $key,
				'regexes' => array_map( array( __CLASS__, 'pattern_regex' ), $patterns ),
			);
		}
		$rel_dir = ltrim( $rel_dir, '/' );
		foreach ( self::$exclude_regexes['regexes'] as $regex ) {
			if ( '' !== $rel_dir && preg_match( $regex, $rel_dir ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether a directory, or one of its parents, is excluded. Patterns only match
	 * directories: a file whose name matches is still scanned.
	 *
	 * @param string $rel_dir Directory, relative to the WordPress core directory.
	 * @return bool
	 */
	public static function is_excluded( $rel_dir ) {
		$dir = untrailingslashit( $rel_dir );
		while ( '' !== $dir && '.' !== $dir && '/' !== $dir ) {
			if ( self::dir_matches_exclude( $dir ) ) {
				return true;
			}
			$dir = dirname( $dir );
		}
		return false;
	}

	/**
	 * Extensions of files that are not hashed unless executable (logs change constantly).
	 *
	 * @return string[]
	 */
	public static function ignored_extensions() {
		/**
		 * Filters the extensions of non-executable files that are never hashed.
		 *
		 * @param string[] $extensions Lowercase extensions without dot. Default `log`.
		 */
		return array_map( 'strtolower', (array) apply_filters( 'olisec_scan_ignored_file_extensions', array( 'log' ) ) );
	}

	/**
	 * Whether a file is checked in a given mode.
	 *
	 * @param string $name File name or path.
	 * @param string $mode `all` or `exec`.
	 * @return bool
	 */
	private static function wanted_file( $name, $mode ) {
		if ( self::is_executable_path( $name ) ) {
			return true;
		}
		if ( 'exec' === $mode ) {
			return false;
		}
		return ! in_array( strtolower( (string) pathinfo( $name, PATHINFO_EXTENSION ) ), self::ignored_extensions(), true );
	}

	/**
	 * Mode that applies to the files directly in a directory: `all`, `exec`, or an empty
	 * string when the directory is not scanned.
	 *
	 * @param string     $rel_dir Directory, relative to the WordPress core directory.
	 * @param array|null $roots   Roots as [ path, recursive, mode, children ] (current settings when null).
	 * @param array|null $skip    Skipped directories (absolute; current settings when null).
	 * @return string
	 */
	public static function dir_mode( $rel_dir, $roots = null, $skip = null ) {
		if ( null === $roots ) {
			$current = self::roots();
			$skip    = self::skip_dirs( $current );
			$roots   = array_map( 'array_values', $current );
		}
		$rel_dir = '.' === $rel_dir ? '' : untrailingslashit( $rel_dir );
		$inside  = static function ( $ancestor ) use ( $rel_dir ) {
			return '' === $ancestor ? ! path_is_absolute( $rel_dir ) : 0 === strpos( $rel_dir, $ancestor . '/' );
		};

		$mode  = '';
		$depth = -1;
		foreach ( $roots as $root ) {
			$root_rel = self::rel_path( $root[0] );
			$length   = strlen( $root_rel );
			if ( $length <= $depth ) {
				continue;
			}
			if ( $rel_dir === $root_rel ) {
				$mode  = isset( $root[2] ) ? (string) $root[2] : 'all';
				$depth = $length;
			} elseif ( ! empty( $root[1] ) && $inside( $root_rel ) ) {
				$mode  = isset( $root[3] ) ? (string) $root[3] : ( isset( $root[2] ) ? (string) $root[2] : 'all' );
				$depth = $length;
			}
		}
		// A skipped directory deeper than the matching root is not walked from that root.
		foreach ( (array) $skip as $dir ) {
			$dir_rel = self::rel_path( $dir );
			if ( strlen( $dir_rel ) > $depth && ( $rel_dir === $dir_rel || $inside( $dir_rel ) ) ) {
				return '';
			}
		}
		if ( '' !== $mode && self::is_excluded( $rel_dir ) ) {
			return 'exec';
		}
		return $mode;
	}

	/**
	 * Whether a file is in the scope of a scan.
	 *
	 * @param string $rel   File path, relative to the WordPress core directory.
	 * @param array  $state Scan state (roots and skipped directories).
	 * @return bool
	 */
	private static function in_scope( $rel, array $state ) {
		$roots = (array) $state['roots'];
		foreach ( $roots as $root ) {
			if ( self::rel_path( $root[0] ) === $rel && empty( $root[1] ) && ! is_dir( $root[0] ) ) {
				return true;
			}
		}
		$parent = dirname( $rel );
		$mode   = self::dir_mode( '.' === $parent ? '' : $parent, $roots, isset( $state['skip'] ) ? (array) $state['skip'] : array() );
		return '' !== $mode && self::wanted_file( $rel, $mode );
	}

	/**
	 * Extensions treated as executable code.
	 *
	 * @return string[]
	 */
	public static function executable_extensions() {
		$extensions = array( 'php', 'php3', 'php4', 'php5', 'php6', 'php7', 'php8', 'phtml', 'phar', 'pht', 'phps', 'inc', 'cgi', 'pl', 'py', 'sh', 'asp', 'aspx', 'jsp', 'shtml' );

		/**
		 * Filters the file extensions treated as executable (listed first, and the only
		 * files checked in uploads and in the wp-content directory itself).
		 *
		 * @param string[] $extensions Lowercase extensions without dot.
		 */
		return array_map( 'strtolower', (array) apply_filters( 'olisec_scan_executable_extensions', $extensions ) );
	}

	/**
	 * Whether a file name is executable code or server configuration. Every extension
	 * counts, so `image.php.jpg` is executable too.
	 *
	 * @param string $path Path or file name.
	 * @return bool
	 */
	public static function is_executable_path( $path ) {
		$name = strtolower( wp_basename( $path ) );
		if ( in_array( $name, array( '.htaccess', '.user.ini', 'php.ini' ), true ) ) {
			return true;
		}
		$parts = explode( '.', $name );
		array_shift( $parts );
		return (bool) array_intersect( $parts, self::executable_extensions() );
	}

	/**
	 * Whether a file is a standard protection placeholder, judged only from its bytes.
	 *
	 * The basename selects the grammar (`index.php` or `.htaccess`). The directory is
	 * never consulted. An `index.php` is benign when it is empty or holds only an
	 * opening `<?php` tag, comments and whitespace, as reported by `token_get_all`.
	 * A `.htaccess` is benign when every
	 * directive denies access (`Deny from all`, `Order deny,allow`, `Order allow,deny`,
	 * `Require all denied`, `Options -Indexes`), or is a comment, or is a `<Files>`,
	 * `<FilesMatch>` or `<IfModule>` block that contains only those. Any other
	 * directive, or PHP that can run, is not benign. Files larger than
	 * {@see BENIGN_MAX_BYTES} are not read.
	 *
	 * @param string $file Absolute path.
	 * @return bool
	 */
	public static function is_benign_protection_file( $file ) {
		$name = strtolower( wp_basename( $file ) );
		if ( ! in_array( $name, array( 'index.php', '.htaccess' ), true ) ) {
			return false;
		}
		$size = @filesize( $file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- File may vanish.
		if ( false === $size || $size > self::BENIGN_MAX_BYTES ) {
			return false;
		}
		if ( 0 === (int) $size ) {
			return true;
		}
		$content = @file_get_contents( $file, false, null, 0, self::BENIGN_MAX_BYTES + 1 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Small local file, size already capped.
		if ( ! is_string( $content ) || strlen( $content ) > self::BENIGN_MAX_BYTES ) {
			return false;
		}
		if ( 0 === strpos( $content, "\xEF\xBB\xBF" ) ) {
			$content = substr( $content, 3 );
		}
		if ( false !== strpos( $content, "\0" ) ) {
			return false;
		}
		return 'index.php' === $name ? self::is_comment_only_index( $content ) : self::is_deny_only_htaccess( $content );
	}

	/**
	 * Whether index.php content is empty or only `<?php`, comments and whitespace.
	 *
	 * `token_get_all` is used so a `//` or `#` comment ends on CR as well as LF. A
	 * `T_OPEN_TAG` counts only when its text is `<?php`, any case, followed by
	 * whitespace or the end of the token. Short tags (`<?`, `<?=`) are refused, as
	 * is any other token, including inline HTML or a closing tag.
	 *
	 * @param string $content File bytes.
	 * @return bool
	 */
	private static function is_comment_only_index( $content ) {
		if ( '' === trim( $content ) ) {
			return true;
		}
		if ( ! function_exists( 'token_get_all' ) ) {
			return false;
		}
		$allowed = array( T_OPEN_TAG, T_WHITESPACE, T_COMMENT, T_DOC_COMMENT );
		foreach ( token_get_all( $content ) as $token ) {
			if ( ! is_array( $token ) || ! in_array( $token[0], $allowed, true ) ) {
				return false;
			}
			// "<?" is also T_OPEN_TAG when short tags are on. Only a full "<?php" tag is benign.
			if ( T_OPEN_TAG === $token[0] && ! preg_match( '/^<\?php(\s|\z)/i', $token[1] ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Whether .htaccess content is only access-denial directives, comments and the
	 * containers that may wrap them.
	 *
	 * @param string $content File bytes.
	 * @return bool
	 */
	private static function is_deny_only_htaccess( $content ) {
		$lines = preg_split( '/\R/', $content );
		if ( ! is_array( $lines ) ) {
			return false;
		}
		$stack = array();
		foreach ( $lines as $line ) {
			$trim = trim( $line );
			if ( '' === $trim || '#' === $trim[0] ) {
				continue;
			}
			if ( preg_match( '/^<\/(Files|FilesMatch|IfModule)\s*>$/i', $trim, $close ) ) {
				$open = array_pop( $stack );
				if ( null === $open || 0 !== strcasecmp( $open, $close[1] ) ) {
					return false;
				}
				continue;
			}
			if ( preg_match( '/^<(Files|FilesMatch|IfModule)(\s+[^>]*)?>$/i', $trim, $open_tag ) ) {
				if ( count( $stack ) >= 8 ) {
					return false;
				}
				$stack[] = $open_tag[1];
				continue;
			}
			$collapsed = preg_replace( '/\s+/', ' ', $trim );
			$directive = preg_replace( '/\s*,\s*/', ',', strtolower( is_string( $collapsed ) ? $collapsed : $trim ) );
			if ( ! is_string( $directive ) ) {
				return false;
			}
			if ( ! in_array( $directive, array( 'deny from all', 'require all denied', 'options -indexes', 'order deny,allow', 'order allow,deny' ), true ) ) {
				return false;
			}
		}
		return array() === $stack;
	}

	/**
	 * Area of a path: core, plugins, themes, mu-plugins, dropins (files directly in
	 * wp-content), content (other wp-content folders), uploads, config or other (anything
	 * else under the WordPress folder).
	 *
	 * @param string $rel Path as stored.
	 * @return string
	 */
	public static function area_of( $rel ) {
		if ( null === self::$area_dirs ) {
			self::$area_dirs = array(
				'uploads'    => self::uploads_dir(),
				'mu-plugins' => Olisec_Paths::mu_plugins_dir(),
				'plugins'    => Olisec_Paths::plugins_dir(),
			);
			foreach ( self::theme_dirs() as $i => $dir ) {
				self::$area_dirs[ 'themes:' . $i ] = $dir;
			}
		}

		$abs = wp_normalize_path( self::abs_path( $rel ) );
		foreach ( self::$area_dirs as $area => $dir ) {
			if ( '' !== $dir && 0 === strpos( $abs, $dir . '/' ) ) {
				return 0 === strpos( $area, 'themes:' ) ? 'themes' : $area;
			}
		}
		$content = Olisec_Paths::content_dir();
		if ( dirname( $abs ) === $content ) {
			return 'dropins';
		}
		if ( 0 === strpos( $abs, $content . '/' ) ) {
			return 'content';
		}
		$config = self::config_path();
		if ( '' !== $config && wp_normalize_path( $config ) === $abs ) {
			return 'config';
		}
		$root = untrailingslashit( Olisec_Paths::root() );
		if ( dirname( $abs ) === $root || 0 === strpos( $abs, $root . '/wp-admin/' ) || 0 === strpos( $abs, Olisec_Paths::includes_dir() . '/' ) ) {
			return 'core';
		}
		return 'other';
	}

	/**
	 * Whether a relative path is inside one of the given directories (relative paths).
	 *
	 * @param string   $rel  Path.
	 * @param string[] $dirs Directories.
	 * @return bool
	 */
	private static function is_under( $rel, array $dirs ) {
		foreach ( $dirs as $dir ) {
			if ( $rel === $dir || 0 === strpos( $rel, $dir . '/' ) || '' === $dir ) {
				return true;
			}
		}
		return false;
	}

	/*
	 * ------------------------------------------------------------------
	 * Baseline and findings storage.
	 * ------------------------------------------------------------------
	 */

	/**
	 * Baseline table.
	 *
	 * @return string
	 */
	private static function baseline_table() {
		return Olisec_Installer::table( 'olisec_files' );
	}

	/**
	 * Findings table.
	 *
	 * @return string
	 */
	private static function findings_table() {
		return Olisec_Installer::table( 'olisec_file_changes' );
	}

	/**
	 * Baseline rows for path hashes.
	 *
	 * @param string[] $path_hashes Path hashes.
	 * @return array<string, object>
	 */
	private static function baseline_rows( array $path_hashes ) {
		global $wpdb;
		if ( ! $path_hashes ) {
			return array();
		}
		$placeholders = implode( ',', array_fill( 0, count( $path_hashes ), '%s' ) );
		return (array) $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
			$wpdb->prepare( "SELECT path_hash, hash, size, mtime FROM %i WHERE path_hash IN ($placeholders)", array_merge( array( self::baseline_table() ), $path_hashes ) ), // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- Placeholders only.
			OBJECT_K
		);
	}

	/**
	 * Writes a baseline row.
	 *
	 * @param string $rel     Relative path.
	 * @param string $hash    Hash.
	 * @param int    $size    Size.
	 * @param int    $mtime   Mtime.
	 * @param int    $scan_id Scan ID.
	 * @return void
	 */
	private static function set_baseline( $rel, $hash, $size, $mtime, $scan_id ) {
		global $wpdb;
		$wpdb->replace( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
			self::baseline_table(),
			array(
				'path_hash' => sha1( $rel ),
				'path'      => $rel,
				'hash'      => $hash,
				'size'      => (int) $size,
				'mtime'     => (int) $mtime,
				'scan_id'   => (int) $scan_id,
			),
			array( '%s', '%s', '%s', '%d', '%d', '%d' )
		);
	}

	/**
	 * Creates or refreshes a finding. The email flag is reset when the content or the
	 * type changed since the last alert, and an accepted checksum mismatch is reopened
	 * when the file changes again.
	 *
	 * @param int    $scan_id Scan ID.
	 * @param string $rel     Relative path.
	 * @param string $type    added|modified|removed|core.
	 * @param string $hash    Current hash (or baseline hash for removals).
	 * @param int    $size    Size.
	 * @param int    $mtime   Mtime.
	 * @return void
	 */
	private static function record_finding( $scan_id, $rel, $type, $hash, $size, $mtime ) {
		global $wpdb;
		$kind = 'core' === $type ? 'checksum' : 'file';
		$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table, upsert.
			$wpdb->prepare(
				'INSERT INTO %i (path_hash, kind, path, change_type, area, executable, hash, size, mtime, first_seen, scan_id, notified, status)
				VALUES (%s, %s, %s, %s, %s, %d, %s, %d, %d, %d, %d, 0, %s)
				ON DUPLICATE KEY UPDATE
					notified = IF(hash = VALUES(hash) AND change_type = VALUES(change_type), notified, 0),
					status = IF(status = %s AND hash = VALUES(hash), status, %s),
					change_type = VALUES(change_type), path = VALUES(path), area = VALUES(area), executable = VALUES(executable),
					hash = VALUES(hash), size = VALUES(size), mtime = VALUES(mtime), scan_id = VALUES(scan_id)',
				self::findings_table(),
				sha1( $rel ),
				$kind,
				$rel,
				$type,
				self::area_of( $rel ),
				self::is_executable_path( $rel ) ? 1 : 0,
				(string) $hash,
				(int) $size,
				(int) $mtime,
				time(),
				(int) $scan_id,
				'open',
				'accepted',
				'open'
			)
		);
	}

	/**
	 * Deletes the file findings of path hashes.
	 *
	 * @param string[] $path_hashes Path hashes.
	 * @return void
	 */
	private static function delete_findings( array $path_hashes ) {
		global $wpdb;
		foreach ( array_chunk( $path_hashes, 200 ) as $chunk ) {
			$placeholders = implode( ',', array_fill( 0, count( $chunk ), '%s' ) );
			$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
				$wpdb->prepare( "DELETE FROM %i WHERE kind = 'file' AND path_hash IN ($placeholders)", array_merge( array( self::findings_table() ), $chunk ) ) // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- Placeholders only.
			);
		}
	}

	/**
	 * Hash of a file: SHA-256 of the content, streamed. Files above the size limit get a
	 * size + mtime fingerprint and are flagged, since their content is not verified.
	 *
	 * @param string $file  Absolute path.
	 * @param bool   $large Set to true when the file was too large to hash.
	 * @return array{hash: string, size: int, mtime: int}|null Null when unreadable.
	 */
	private static function hash_file( $file, &$large = false ) {
		$size  = @filesize( $file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- File may vanish during the scan.
		$mtime = @filemtime( $file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- File may vanish during the scan.
		if ( false === $size || false === $mtime ) {
			return null;
		}

		/**
		 * Filters the size above which files are not hashed but fingerprinted by size and
		 * modification time (and reported as not verified).
		 *
		 * @param int $bytes Bytes. Default 512 MB.
		 */
		$max   = (int) apply_filters( 'olisec_scan_max_file_size', 512 * MB_IN_BYTES );
		$large = $size > $max;
		$hash  = $large ? hash( 'sha256', 'large:' . $size . ':' . $mtime ) : @hash_file( 'sha256', $file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable files are reported.
		if ( false === $hash ) {
			return null;
		}
		return array(
			'hash'  => $hash,
			'size'  => (int) $size,
			'mtime' => (int) $mtime,
		);
	}

	/**
	 * Lists the files under paths (recursive) that a scan would check, with the same
	 * modes: only executable files in excluded or `exec` folders, no ignored files.
	 *
	 * @param string[] $paths Absolute paths (files or directories).
	 * @return string[] Absolute file paths.
	 */
	private static function list_files( array $paths ) {
		$files = array();
		foreach ( $paths as $path ) {
			$path = untrailingslashit( wp_normalize_path( $path ) );
			if ( is_file( $path ) ) {
				$parent = dirname( self::rel_path( $path ) );
				$mode   = self::dir_mode( '.' === $parent ? '' : $parent );
				if ( self::wanted_file( $path, '' === $mode ? 'all' : $mode ) ) {
					$files[] = $path;
				}
				continue;
			}
			if ( ! is_dir( $path ) ) {
				continue;
			}
			$mode  = self::dir_mode( self::rel_path( $path ) );
			$stack = array( array( $path, '' === $mode ? 'all' : $mode ) );
			while ( $stack ) {
				list( $dir, $mode ) = array_pop( $stack );
				$entries            = @scandir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Unreadable directories are skipped.
				foreach ( false === $entries ? array() : $entries as $entry ) {
					if ( '.' === $entry || '..' === $entry ) {
						continue;
					}
					$full = $dir . '/' . $entry;
					if ( is_dir( $full ) ) {
						if ( ! is_link( $full ) ) {
							$stack[] = array( $full, self::dir_matches_exclude( self::rel_path( $full ) ) ? 'exec' : $mode );
						}
					} elseif ( is_file( $full ) && self::wanted_file( $entry, $mode ) ) {
						$files[] = $full;
					}
				}
			}
		}
		return $files;
	}

	/*
	 * ------------------------------------------------------------------
	 * Installs, updates and deletions.
	 * ------------------------------------------------------------------
	 */

	/**
	 * Core files and directories replaced by core updates.
	 *
	 * @return string[]
	 */
	public static function core_paths() {
		$paths = array( Olisec_Paths::admin_dir(), Olisec_Paths::includes_dir() );
		foreach ( (array) glob( Olisec_Paths::root() . '*' ) as $file ) {
			if ( is_string( $file ) && is_file( $file ) && 'wp-config.php' !== basename( $file ) ) {
				$paths[] = $file;
			}
		}

		/**
		 * Filters the paths rebaselined after a core update.
		 *
		 * @param string[] $paths Absolute paths.
		 */
		return (array) apply_filters( 'olisec_scan_core_paths', $paths );
	}

	/**
	 * Path of a plugin (directory, or file for single-file plugins).
	 *
	 * @param string $plugin Plugin basename.
	 * @return string
	 */
	private static function plugin_path( $plugin ) {
		$dir = dirname( (string) $plugin );
		return '.' === $dir ? Olisec_Paths::plugins_dir() . '/' . $plugin : Olisec_Paths::plugins_dir() . '/' . $dir;
	}

	/**
	 * Paths of the packages an upgrader works on.
	 *
	 * @param WP_Upgrader|object|null $upgrader   Upgrader.
	 * @param array<string, mixed>    $hook_extra Extra.
	 * @return string[]
	 */
	private static function package_paths( $upgrader, $hook_extra ) {
		$hook_extra = is_array( $hook_extra ) ? $hook_extra : array();
		$type       = isset( $hook_extra['type'] ) ? (string) $hook_extra['type'] : '';
		$paths      = array();

		if ( 'core' === $type || ( class_exists( 'Core_Upgrader', false ) && $upgrader instanceof Core_Upgrader ) ) {
			return self::core_paths();
		}
		if ( 'translation' === $type || ( class_exists( 'Language_Pack_Upgrader', false ) && $upgrader instanceof Language_Pack_Upgrader ) ) {
			return array( WP_LANG_DIR );
		}

		$plugins = array();
		if ( ! empty( $hook_extra['plugins'] ) ) {
			$plugins = (array) $hook_extra['plugins'];
		} elseif ( ! empty( $hook_extra['plugin'] ) ) {
			$plugins = array( $hook_extra['plugin'] );
		}
		foreach ( $plugins as $plugin ) {
			$paths[] = self::plugin_path( $plugin );
		}

		$themes = array();
		if ( ! empty( $hook_extra['themes'] ) ) {
			$themes = (array) $hook_extra['themes'];
		} elseif ( ! empty( $hook_extra['theme'] ) ) {
			$themes = array( $hook_extra['theme'] );
		}
		foreach ( $themes as $theme ) {
			$paths[] = get_theme_root( (string) $theme ) . '/' . $theme;
		}

		return $paths;
	}

	/**
	 * Before a package is downloaded: remembers which files of the package already
	 * differed from the baseline, so that rebaseline() does not accept them unless the
	 * update actually rewrote them.
	 *
	 * @param mixed                   $reply      Filter value, returned unchanged.
	 * @param string                  $package    Package URL.
	 * @param WP_Upgrader|object|null $upgrader   Upgrader.
	 * @param array<string, mixed>    $hook_extra Extra.
	 * @return mixed
	 */
	public static function on_pre_download( $reply, $package = '', $upgrader = null, $hook_extra = array() ) {
		self::$last_package = is_string( $package ) ? $package : '';
		$hook_extra         = is_array( $hook_extra ) ? $hook_extra : array();
		if ( '' !== self::$last_package && ( ! isset( $hook_extra['action'] ) || 'install' !== $hook_extra['action'] ) && ! self::is_trusted_update_package( self::$last_package ) && ! self::package_matches_update_transient( self::$last_package, $hook_extra ) ) {
			$what = isset( $hook_extra['plugin'] ) ? (string) $hook_extra['plugin'] : ( isset( $hook_extra['theme'] ) ? (string) $hook_extra['theme'] : ( isset( $hook_extra['type'] ) ? (string) $hook_extra['type'] : '' ) );

			self::$offsite_updates[ '' !== $what ? $what : self::describe_source( self::$last_package ) ] = self::describe_source( self::$last_package );
		}
		if ( ! self::baseline_is_empty() ) {
			self::snapshot( self::package_paths( $upgrader, $hook_extra ) );
		}
		return $reply;
	}

	/**
	 * Records the current hash of files under paths that differ from the baseline.
	 *
	 * @param string[] $paths Absolute paths.
	 * @return void
	 */
	public static function snapshot( array $paths ) {
		foreach ( array_chunk( self::list_files( $paths ), 200 ) as $chunk ) {
			$items = array();
			foreach ( $chunk as $file ) {
				$rel                   = self::rel_path( $file );
				$items[ sha1( $rel ) ] = array( $file, $rel );
			}
			$baseline = self::baseline_rows( array_keys( $items ) );
			foreach ( $items as $path_hash => $item ) {
				$current = self::hash_file( $item[0] );
				if ( $current && ( ! isset( $baseline[ $path_hash ] ) || ! hash_equals( (string) $baseline[ $path_hash ]->hash, $current['hash'] ) ) ) {
					self::$snapshots[ $item[1] ] = $current['hash'];
				}
			}
		}
	}

	/**
	 * Accepts the result of an install, update or deletion for the package's own paths.
	 *
	 * Every file under the paths is hashed and written to the baseline, except files that
	 * already differed from the baseline before the update and that the update did not
	 * rewrite (same hash as in the pre-update snapshot): those stay reported. Baseline
	 * entries of files that no longer exist are dropped. Modification times are never
	 * used, so a file changed after the update (even with a backdated mtime) is reported
	 * by the next scan.
	 *
	 * @param string[] $paths Absolute paths.
	 * @param string   $label Description for the activity log, e.g. "plugin update".
	 * @return int Number of files rebaselined.
	 */
	public static function rebaseline( array $paths, $label = '' ) {
		global $wpdb;

		$state = self::get_state();
		if ( self::baseline_is_empty() || ( $state && ! empty( $state['initial'] ) && self::is_running() ) ) {
			return 0;
		}
		$scan_id = $state && self::is_running() ? (int) $state['id'] : (int) get_option( 'olisec_last_scan_id', 0 );

		$todo = array();
		foreach ( $paths as $path ) {
			$rel = self::rel_path( (string) $path );
			if ( '' !== $rel && empty( self::$rebaselined[ $rel ] ) ) {
				self::$rebaselined[ $rel ] = true;
				$todo[ $rel ]              = $path;
			}
		}
		if ( ! $todo ) {
			return 0;
		}

		foreach ( $todo as $rel => $path ) {
			if ( ! file_exists( $path ) ) {
				$wpdb->delete( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
					self::findings_table(),
					array(
						'path_hash' => sha1( $rel ),
						'kind'      => 'package',
					),
					array( '%s', '%s' )
				);
			}
		}

		$count    = 0;
		$kept     = array();
		$replaced = array();
		$seen     = array();
		foreach ( self::list_files( array_values( $todo ) ) as $file ) {
			$rel     = self::rel_path( $file );
			$current = self::hash_file( $file );
			if ( ! $current ) {
				continue;
			}
			$seen[ sha1( $rel ) ] = true;
			if ( isset( self::$snapshots[ $rel ] ) ) {
				if ( hash_equals( self::$snapshots[ $rel ], $current['hash'] ) ) {
					$kept[] = $rel;
					continue;
				}
				$replaced[] = $rel;
			}
			self::set_baseline( $rel, $current['hash'], $current['size'], $current['mtime'], $scan_id );
			self::delete_findings( array( sha1( $rel ) ) );
			++$count;
		}

		// Files the update or deletion removed.
		$gone = array();
		foreach ( array_keys( $todo ) as $rel ) {
			$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
				$wpdb->prepare( 'SELECT path_hash FROM %i WHERE path = %s OR path LIKE %s', self::baseline_table(), $rel, $wpdb->esc_like( $rel ) . '/%' )
			);
			foreach ( $rows as $row ) {
				if ( empty( $seen[ $row->path_hash ] ) ) {
					$gone[] = $row->path_hash;
				}
			}
		}
		foreach ( array_chunk( $gone, 200 ) as $chunk ) {
			$placeholders = implode( ',', array_fill( 0, count( $chunk ), '%s' ) );
			$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
				$wpdb->prepare( "DELETE FROM %i WHERE path_hash IN ($placeholders)", array_merge( array( self::baseline_table() ), $chunk ) ) // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- Placeholders only.
			);
			self::delete_findings( $chunk );
		}

		if ( $count || $gone ) {
			Olisec_Activity_Log::log(
				'scan_rebaselined',
				sprintf(
					/* translators: 1: number of files, 2: number of files, 3: operation, e.g. "plugin update". */
					__( 'Baseline updated for %1$d files and %2$d removed files after: %3$s.', 'oli-security' ),
					$count,
					count( $gone ),
					'' !== $label ? $label : __( 'update', 'oli-security' )
				),
				array(
					'user'    => 0,
					'context' => array( 'paths' => array_keys( $todo ) ),
				)
			);
		}
		if ( $replaced ) {
			Olisec_Activity_Log::log(
				'scan_update_replaced',
				sprintf(
					/* translators: %d: number of files. */
					_n( '%d file had unexpected changes before the update; the update replaced it.', '%d files had unexpected changes before the update; the update replaced them.', count( $replaced ), 'oli-security' ),
					count( $replaced )
				),
				array(
					'user'    => 0,
					'context' => array( 'paths' => array_slice( $replaced, 0, 100 ) ),
				)
			);
		}

		/**
		 * Fires after the baseline was updated for an install, update or deletion.
		 *
		 * @param string[] $paths    Relative paths of the packages.
		 * @param int      $count    Files accepted.
		 * @param string[] $kept     Files left unaccepted (changed before the update, untouched by it).
		 */
		do_action( 'olisec_scan_rebaselined', array_keys( $todo ), $count, $kept );

		return $count;
	}

	/**
	 * Upgrader finished: install / update of plugins, themes or core.
	 *
	 * @param WP_Upgrader|object   $upgrader   Upgrader.
	 * @param array<string, mixed> $hook_extra Extra.
	 * @return void
	 */
	public static function on_upgrader_complete( $upgrader, $hook_extra ) {
		$hook_extra = is_array( $hook_extra ) ? $hook_extra : array();
		$action     = isset( $hook_extra['action'] ) ? (string) $hook_extra['action'] : 'update';
		$official   = 'update' === $action && self::is_official_update_package( self::$last_package, $hook_extra );
		if ( $official ) {
			self::forget_offsite_package( $hook_extra );
			self::log_official_update( self::$last_package );
		}

		$paths       = self::package_paths( $upgrader, $hook_extra );
		$destination = '';
		if ( is_object( $upgrader ) && isset( $upgrader->result ) && is_array( $upgrader->result ) && ! empty( $upgrader->result['destination'] ) ) {
			$destination = (string) $upgrader->result['destination'];
			$paths[]     = $destination;
		}
		$type    = isset( $hook_extra['type'] ) ? (string) $hook_extra['type'] : '';
		$replace = '' !== $destination && self::is_existing_package( $destination ) && ! $official && ( 'update' === $action || self::source_is_unapproved( self::$last_package ) );
		if ( $replace ) {
			// The replacement email is the one message for this event.
			self::forget_offsite_package( $hook_extra );
		}
		self::report_offsite_updates();
		if ( ! $paths ) {
			return;
		}
		self::rebaseline( $paths, trim( $type . ' ' . $action ) );

		// A real first install only. Replacing an existing slug, including this plugin,
		// is a different event unless the package came from the official channel.
		if ( 'install' === $action && in_array( $type, array( 'plugin', 'theme' ), true ) && '' !== $destination && self::is_new_package( $destination ) ) {
			self::record_install( $destination, $type, self::$last_package );
		} elseif ( $replace ) {
			self::record_replaced( $destination, '' !== $type ? $type : 'plugin', self::$last_package );
		}
	}

	/**
	 * Remembers which plugins and themes are already installed, before files are replaced.
	 *
	 * @param mixed                $response   Filter value, returned unchanged.
	 * @param array<string, mixed> $hook_extra Extra.
	 * @return mixed
	 */
	public static function note_installed_packages( $response, $hook_extra = array() ) {
		unset( $hook_extra );
		self::$installed_slugs = self::current_package_slugs();
		return $response;
	}

	/**
	 * Directory names of installed plugins and themes.
	 *
	 * @return string[]
	 */
	private static function current_package_slugs() {
		$slugs       = array();
		$plugins_dir = Olisec_Paths::plugins_dir();
		if ( is_dir( $plugins_dir ) ) {
			$entries = scandir( $plugins_dir );
			if ( is_array( $entries ) ) {
				foreach ( $entries as $entry ) {
					if ( '.' !== $entry && '..' !== $entry ) {
						$slugs[] = $entry;
					}
				}
			}
		}
		foreach ( wp_get_themes() as $theme ) {
			$slugs[] = $theme->get_stylesheet();
		}
		return array_values( array_unique( $slugs ) );
	}

	/**
	 * Whether a completed install is a package that was not already on the site.
	 *
	 * @param string $destination Absolute package path.
	 * @return bool
	 */
	private static function is_new_package( $destination ) {
		if ( self::is_self_package( $destination ) ) {
			return false;
		}
		$slug = basename( untrailingslashit( wp_normalize_path( $destination ) ) );
		if ( '' === $slug || '.' === $slug ) {
			return false;
		}
		return ! is_array( self::$installed_slugs ) || ! in_array( $slug, self::$installed_slugs, true );
	}

	/**
	 * Whether the destination was already on the site, including this plugin.
	 *
	 * @param string $destination Absolute package path.
	 * @return bool
	 */
	private static function is_existing_package( $destination ) {
		if ( self::is_self_package( $destination ) ) {
			return true;
		}
		if ( ! is_array( self::$installed_slugs ) ) {
			return false;
		}
		$slug = basename( untrailingslashit( wp_normalize_path( $destination ) ) );
		return '' !== $slug && '.' !== $slug && in_array( $slug, self::$installed_slugs, true );
	}

	/**
	 * Whether the package did not come from the official WordPress.org updater.
	 *
	 * An empty source is not, by itself, a replacement. An update that does not match
	 * the official channel is decided by the caller. An upload or any other host is unapproved.
	 *
	 * @param string $package Package URL or local file.
	 * @return bool
	 */
	private static function source_is_unapproved( $package ) {
		$package = trim( (string) $package );
		if ( '' === $package ) {
			return false;
		}
		return ! self::is_wordpress_org_package( $package );
	}

	/**
	 * Logs and, when the alert is enabled, emails a replacement of an existing package.
	 *
	 * @param string $path    Absolute package path.
	 * @param string $type    plugin|theme.
	 * @param string $package Package URL or local file.
	 * @return void
	 */
	public static function record_replaced( $path, $type, $package = '' ) {
		$rel     = self::rel_path( $path );
		$details = array_merge(
			self::actor(),
			array(
				'type'   => $type,
				'time'   => time(),
				'source' => self::describe_source( $package ),
				'ip'     => Olisec_IP::get_client_ip(),
			)
		);
		update_option(
			'olisec_package_replaced',
			array(
				'path'   => $rel,
				'source' => $details['source'],
				'time'   => $details['time'],
			),
			false
		);
		Olisec_Activity_Log::log(
			'scan_package_replaced',
			sprintf(
				/* translators: 1: path, 2: source. */
				__( 'Package replaced from an unapproved source: %1$s (source: %2$s).', 'oli-security' ),
				$rel,
				'' !== $details['source'] ? $details['source'] : __( 'unknown', 'oli-security' )
			),
			array(
				'severity'    => 'warning',
				'object_type' => $type,
				'object_id'   => $rel,
				'context'     => $details,
			)
		);
		if ( Olisec_Settings::get( 'scan_replaced_alert' ) ) {
			self::send_replaced_alert( $rel, $details );
		}
	}

	/**
	 * Emails the chosen alert recipients about a replaced package.
	 *
	 * @param string               $rel     Package path.
	 * @param array<string, mixed> $details Who, when, source.
	 * @return void
	 */
	private static function send_replaced_alert( $rel, array $details ) {
		$site = wp_specialchars_decode( (string) get_option( 'blogname' ), ENT_QUOTES );
		$to   = self::alert_recipients();
		if ( ! $to ) {
			return;
		}
		wp_mail(
			$to,
			sprintf(
				/* translators: 1: site name, 2: package path. */
				__( '[%1$s] Package replaced: %2$s', 'oli-security' ),
				$site,
				wp_basename( $rel )
			),
			implode(
				"\n",
				array(
					sprintf(
						/* translators: %s: site URL. */
						__( 'An existing plugin or theme was replaced on %s from outside the official update channel.', 'oli-security' ),
						home_url( '/' )
					),
					'',
					'  ' . $rel,
					'  ' . ( '' !== $details['source'] ? $details['source'] : __( 'unknown', 'oli-security' ) ),
					'',
					__( 'Its files were accepted into the baseline. If you did not expect this replacement, review the package and the activity log.', 'oli-security' ),
					admin_url( 'options-general.php?page=oli-security&tab=log' ),
				)
			)
		);
	}

	/**
	 * Whether the path is this plugin.
	 *
	 * @param string $path Absolute or relative path.
	 * @return bool
	 */
	private static function is_self_package( $path ) {
		$rel  = untrailingslashit( self::rel_path( $path ) );
		$self = untrailingslashit( self::rel_path( OLISEC_DIR ) );
		if ( '' === $self ) {
			return false;
		}
		return $rel === $self || 0 === strpos( $rel, $self . '/' );
	}

	/*
	 * ------------------------------------------------------------------
	 * New packages.
	 * ------------------------------------------------------------------
	 */

	/**
	 * Whether a package is downloaded over HTTPS from wordpress.org.
	 *
	 * @param string $package Package URL or local file.
	 * @return bool
	 */
	public static function is_wordpress_org_package( $package ) {
		$parts = wp_parse_url( (string) $package );
		if ( ! is_array( $parts ) || empty( $parts['host'] ) || empty( $parts['scheme'] ) || 'https' !== strtolower( $parts['scheme'] ) || isset( $parts['user'] ) ) {
			return false;
		}
		$host = strtolower( $parts['host'] );
		return 'wordpress.org' === $host || '.wordpress.org' === substr( $host, -14 );
	}

	/**
	 * Whether the download URL stays on HTTPS wordpress.org after redirects.
	 *
	 * A redirect to another host, or from https to http, is refused. Checksums
	 * are not downloaded.
	 *
	 * @param string $package Package URL.
	 * @return bool
	 */
	public static function download_stays_on_wordpress_org( $package ) {
		if ( ! self::is_wordpress_org_package( $package ) ) {
			return false;
		}
		$url = (string) $package;
		for ( $hop = 0; $hop < 5; $hop++ ) {
			$response = wp_remote_head(
				$url,
				array(
					'redirection' => 0,
					'sslverify'   => true,
					'timeout'     => 5,
				)
			);
			if ( is_wp_error( $response ) ) {
				return false;
			}
			$code = (int) wp_remote_retrieve_response_code( $response );
			if ( $code >= 200 && $code < 300 ) {
				return self::is_wordpress_org_package( $url );
			}
			if ( $code < 300 || $code >= 400 ) {
				return false;
			}
			$location = wp_remote_retrieve_header( $response, 'location' );
			if ( ! is_string( $location ) || '' === $location ) {
				return false;
			}
			$next = self::absolute_redirect( $url, $location );
			if ( ! self::is_wordpress_org_package( $next ) ) {
				return false;
			}
			$url = $next;
		}
		return false;
	}

	/**
	 * Resolves a redirect Location against the URL that returned it.
	 *
	 * @param string $current  Requested URL.
	 * @param string $location Location header.
	 * @return string
	 */
	private static function absolute_redirect( $current, $location ) {
		$location = trim( $location );
		if ( preg_match( '#^https?://#i', $location ) ) {
			return $location;
		}
		$parts = wp_parse_url( $current );
		if ( ! is_array( $parts ) || empty( $parts['scheme'] ) || empty( $parts['host'] ) ) {
			return '';
		}
		$base = $parts['scheme'] . '://' . $parts['host'];
		if ( ! empty( $parts['port'] ) ) {
			$base .= ':' . (int) $parts['port'];
		}
		if ( isset( $location[0] ) && '/' === $location[0] ) {
			return $base . $location;
		}
		$path = isset( $parts['path'] ) ? (string) $parts['path'] : '/';
		$dir  = substr( $path, 0, (int) strrpos( $path, '/' ) );
		return $base . $dir . '/' . $location;
	}

	/**
	 * Whether an update package is the one WordPress offered.
	 *
	 * wordpress.org stays official. Any other host is official when the action is an
	 * update and the URL is the package offered for that same plugin or theme in the
	 * update_plugins or update_themes transient. The comparison requires HTTPS. It
	 * uses scheme, host, path and the query string, except known license parameters.
	 * User info is ignored.
	 *
	 * @param string               $package    Package URL or local file.
	 * @param array<string, mixed> $hook_extra Upgrader hook data naming the plugin or theme.
	 * @return bool
	 */
	public static function is_official_update_package( $package, array $hook_extra = array() ) {
		if ( self::is_wordpress_org_package( $package ) ) {
			return true;
		}
		return self::package_matches_update_transient( $package, $hook_extra );
	}

	/**
	 * Whether the URL is the package offered for the plugin or theme being updated.
	 *
	 * @param string               $package    Package URL.
	 * @param array<string, mixed> $hook_extra Upgrader hook data.
	 * @return bool
	 */
	public static function package_matches_update_transient( $package, array $hook_extra = array() ) {
		$needle = self::package_identity( $package );
		if ( '' === $needle ) {
			return false;
		}
		foreach ( self::hook_extension_slugs( $hook_extra, 'plugin' ) as $slug ) {
			if ( self::offered_package_is( 'update_plugins', $slug, $needle ) ) {
				return true;
			}
		}
		foreach ( self::hook_extension_slugs( $hook_extra, 'theme' ) as $slug ) {
			if ( self::offered_package_is( 'update_themes', $slug, $needle ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Plugin or theme slugs named by an upgrader hook.
	 *
	 * @param array<string, mixed> $hook_extra Upgrader hook data.
	 * @param string               $singular  plugin or theme.
	 * @return string[]
	 */
	private static function hook_extension_slugs( array $hook_extra, $singular ) {
		$slugs = array();
		if ( ! empty( $hook_extra[ $singular ] ) && is_string( $hook_extra[ $singular ] ) ) {
			$slugs[] = $hook_extra[ $singular ];
		}
		$plural = $singular . 's';
		if ( ! empty( $hook_extra[ $plural ] ) && is_array( $hook_extra[ $plural ] ) ) {
			foreach ( $hook_extra[ $plural ] as $slug ) {
				if ( is_string( $slug ) && '' !== $slug ) {
					$slugs[] = $slug;
				}
			}
		}
		return array_values( array_unique( $slugs ) );
	}

	/**
	 * Whether one transient entry offers this package identity.
	 *
	 * @param string $transient update_plugins or update_themes.
	 * @param string $slug      Plugin file or theme stylesheet.
	 * @param string $needle    Result of package_identity().
	 * @return bool
	 */
	private static function offered_package_is( $transient, $slug, $needle ) {
		$data = get_site_transient( $transient );
		if ( ! is_object( $data ) || empty( $data->response ) || ! is_array( $data->response ) || ! isset( $data->response[ $slug ] ) ) {
			return false;
		}
		$item = $data->response[ $slug ];
		$url  = '';
		if ( is_object( $item ) && isset( $item->package ) ) {
			$url = (string) $item->package;
		} elseif ( is_array( $item ) && isset( $item['package'] ) ) {
			$url = (string) $item['package'];
		}
		return '' !== $url && self::package_identity( $url ) === $needle;
	}

	/**
	 * HTTPS scheme, host, path and query of a package URL.
	 *
	 * User info is dropped. Known license parameters are dropped. Any other query
	 * parameter stays, so two download.php URLs that differ by the package id do
	 * not match. An http URL has no identity.
	 *
	 * @param string $package Package URL or local file.
	 * @return string Empty when the value is not an HTTPS URL.
	 */
	private static function package_identity( $package ) {
		$parts = wp_parse_url( trim( (string) $package ) );
		if ( ! is_array( $parts ) || empty( $parts['host'] ) || empty( $parts['scheme'] ) || 'https' !== strtolower( (string) $parts['scheme'] ) ) {
			return '';
		}
		$path  = isset( $parts['path'] ) ? untrailingslashit( (string) $parts['path'] ) : '';
		$query = array();
		if ( ! empty( $parts['query'] ) ) {
			$parsed = array();
			parse_str( (string) $parts['query'], $parsed );
			foreach ( $parsed as $name => $value ) {
				if ( in_array( strtolower( (string) $name ), self::license_query_keys(), true ) ) {
					continue;
				}
				$query[ strtolower( (string) $name ) ] = is_scalar( $value ) ? (string) $value : (string) wp_json_encode( $value );
			}
			ksort( $query );
		}
		$tail = $query ? '?' . http_build_query( $query ) : '';
		return 'https://' . strtolower( (string) $parts['host'] ) . $path . $tail;
	}

	/**
	 * Query parameters that carry a license or other secret, not the package identity.
	 *
	 * @return string[]
	 */
	private static function license_query_keys() {
		return array( 'license', 'licence', 'token', 'key', 'api_key', 'apikey', 'secret', 'auth', 'password', 'pass', 'serial', 'purchase_code', 'code' );
	}

	/**
	 * Drops one package from the offsite queue without touching the other packages
	 * of a bulk update.
	 *
	 * @param array<string, mixed> $hook_extra Extra.
	 * @return void
	 */
	private static function forget_offsite_package( array $hook_extra ) {
		$keys = array( self::describe_source( self::$last_package ) );
		foreach ( array( 'plugin', 'theme', 'type' ) as $name ) {
			if ( ! empty( $hook_extra[ $name ] ) && is_string( $hook_extra[ $name ] ) ) {
				$keys[] = $hook_extra[ $name ];
			}
		}
		foreach ( $keys as $key ) {
			if ( '' !== $key ) {
				unset( self::$offsite_updates[ $key ] );
			}
		}
	}

	/**
	 * Records an update from wordpress.org or from the package URL WordPress offered.
	 * No email is sent.
	 *
	 * @param string $package Package URL.
	 * @return void
	 */
	private static function log_official_update( $package ) {
		$source = self::describe_source( $package );
		Olisec_Activity_Log::log(
			'scan_update_official',
			sprintf(
				/* translators: %s: package URL or file name. */
				__( 'Update accepted from the official channel: %s', 'oli-security' ),
				'' !== $source ? $source : __( 'unknown', 'oli-security' )
			),
			array(
				'severity' => 'info',
				'context'  => array( 'source' => $source ),
			)
		);
	}

	/**
	 * Whether an update package comes over HTTPS from wordpress.org or from a host the
	 * site owner listed as a trusted update server (exact host match, no credentials).
	 *
	 * @param string $package Package URL.
	 * @return bool
	 */
	public static function is_trusted_update_package( $package ) {
		if ( self::is_wordpress_org_package( $package ) ) {
			return true;
		}
		$parts = wp_parse_url( (string) $package );
		if ( ! is_array( $parts ) || empty( $parts['host'] ) || empty( $parts['scheme'] ) || 'https' !== strtolower( $parts['scheme'] ) || isset( $parts['user'] ) ) {
			return false;
		}
		return in_array( strtolower( $parts['host'] ), self::trusted_update_hosts(), true );
	}

	/**
	 * Update servers, besides wordpress.org, whose updates are not reported.
	 *
	 * @return string[] Lowercase host names.
	 */
	public static function trusted_update_hosts() {
		$hosts = (array) Olisec_Settings::get( 'scan_trusted_update_hosts' );

		/**
		 * Filters the hosts whose HTTPS update packages are not reported as coming from
		 * outside wordpress.org. Each entry must be an exact host name; hosts that serve
		 * files uploaded by anyone (Olisec_Settings::SHARED_HOSTS) are ignored.
		 *
		 * @param string[] $hosts Host names from the settings.
		 */
		$hosts = (array) apply_filters( 'olisec_trusted_update_hosts', $hosts );

		$clean = array();
		foreach ( $hosts as $host ) {
			$host = is_string( $host ) ? strtolower( trim( $host ) ) : '';
			if ( Olisec_Settings::is_host_name( $host ) && ! Olisec_Settings::is_shared_host( $host ) ) {
				$clean[] = $host;
			}
		}
		return array_values( array_unique( $clean ) );
	}

	/**
	 * Logs and emails the updates of this request that did not come from wordpress.org
	 * (extensions with their own update server, or a filter that replaced a package URL).
	 *
	 * @return void
	 */
	private static function report_offsite_updates() {
		$updates               = self::$offsite_updates;
		self::$offsite_updates = array();
		if ( ! $updates ) {
			return;
		}

		$lines = array();
		foreach ( $updates as $what => $source ) {
			$lines[] = '  ' . $what . ' <= ' . ( '' !== $source ? $source : __( 'unknown', 'oli-security' ) );
		}
		Olisec_Activity_Log::log(
			'scan_update_offsite',
			sprintf(
				/* translators: %s: list of packages and their sources. */
				__( 'Update downloaded from outside wordpress.org: %s', 'oli-security' ),
				implode( '; ', array_map( 'trim', $lines ) )
			),
			array( 'context' => array( 'updates' => $updates ) )
		);

		$site = wp_specialchars_decode( (string) get_option( 'blogname' ), ENT_QUOTES );
		$to   = self::recipients();
		if ( ! $to ) {
			return;
		}
		wp_mail(
			$to,
			/* translators: %s: site name. */
			sprintf( __( '[%s] Update downloaded from outside wordpress.org', 'oli-security' ), $site ),
			implode(
				"\n",
				array_merge(
					array(
						/* translators: %s: site URL. */
						sprintf( __( 'These updates on %s were not downloaded from wordpress.org:', 'oli-security' ), home_url( '/' ) ),
						'',
					),
					$lines,
					array(
						'',
						__( 'This is expected for extensions that use their own update server. If you do not recognise a source, check the activity log and the plugin or theme files.', 'oli-security' ),
						admin_url( 'options-general.php?page=oli-security&tab=log' ),
					)
				)
			)
		);
	}

	/**
	 * Readable source of a package without credentials or query strings (which may hold
	 * license keys): the download URL, or the name of an uploaded zip file.
	 *
	 * @param string $package Package URL or local file.
	 * @return string
	 */
	public static function describe_source( $package ) {
		$package = trim( (string) $package );
		if ( '' === $package ) {
			return '';
		}
		if ( preg_match( '#^https?://#i', $package ) ) {
			$parts = wp_parse_url( $package );
			if ( empty( $parts['host'] ) ) {
				return '';
			}
			return strtolower( $parts['scheme'] ) . '://' . $parts['host'] . ( isset( $parts['path'] ) ? $parts['path'] : '' );
		}
		/* translators: %s: file name. */
		return sprintf( __( 'uploaded file %s', 'oli-security' ), wp_basename( $package ) );
	}

	/**
	 * Who triggered the current request, for install details.
	 *
	 * @return array{user_id: int, user_login: string, via: string}
	 */
	private static function actor() {
		$user = wp_get_current_user();
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			$via = 'wp-cli';
		} elseif ( wp_doing_cron() ) {
			$via = 'cron';
		} else {
			$via = 'dashboard';
		}
		return array(
			'user_id'    => (int) $user->ID,
			'user_login' => $user->exists() ? (string) $user->user_login : '',
			'via'        => $via,
		);
	}

	/**
	 * Whether a new package may be accepted without review (optional setting): the
	 * installer is an administrator whose current session passed two-factor authentication.
	 *
	 * @param string $type plugin|theme.
	 * @return bool
	 */
	private static function auto_accept_install( $type ) {
		if ( ! Olisec_Settings::get( 'scan_auto_accept_installs' ) || ! Olisec_Plugin::instance()->two_factor_loaded() ) {
			return false;
		}
		$user = wp_get_current_user();
		return $user->exists()
			&& user_can( $user, 'theme' === $type ? 'install_themes' : 'install_plugins' )
			&& Olisec_Two_Factor::uses_2fa( $user )
			&& Olisec_Two_Factor::current_session_verified();
	}

	/**
	 * Records a newly installed plugin or theme: finding, activity log and immediate alert.
	 *
	 * @param string $path    Absolute package path.
	 * @param string $type    plugin|theme.
	 * @param string $package Package URL or local file.
	 * @return void
	 */
	public static function record_install( $path, $type, $package = '' ) {
		$rel = self::rel_path( $path );
		if ( self::accept_known_install( $path, $type, $package, $rel ) ) {
			return;
		}
		$details = array_merge(
			self::actor(),
			array(
				'type'   => $type,
				'time'   => time(),
				'source' => self::describe_source( $package ),
				'ip'     => Olisec_IP::get_client_ip(),
			)
		);
		$auto    = self::auto_accept_install( $type );

		if ( ! $auto ) {
			self::record_package_finding( $rel, $details, true );
		}

		Olisec_Activity_Log::log(
			'scan_package_installed',
			sprintf(
				/* translators: 1: path, 2: source. */
				$auto ? __( 'New package installed and accepted automatically (two-factor verified administrator): %1$s (source: %2$s).', 'oli-security' ) : __( 'New package installed, waiting for review: %1$s (source: %2$s).', 'oli-security' ),
				$rel,
				'' !== $details['source'] ? $details['source'] : __( 'unknown', 'oli-security' )
			),
			array(
				'object_type' => $type,
				'object_id'   => $rel,
				'context'     => $details,
			)
		);
		self::send_install_alert( $rel, $details, $auto );
	}

	/**
	 * Accepts a new install that was announced with WP-CLI, or an approved slug
	 * downloaded from wordpress.org. Anything else returns false and is alerted.
	 *
	 * An approved slug from any other source is not accepted: the directory name
	 * alone is not enough, and the Author header is never consulted.
	 *
	 * @param string $path    Absolute package path.
	 * @param string $type    plugin or theme.
	 * @param string $package Package URL or local file.
	 * @param string $rel     Package path as stored.
	 * @return bool
	 */
	private static function accept_known_install( $path, $type, $package, $rel ) {
		if ( ! in_array( $type, array( 'plugin', 'theme' ), true ) || ! Olisec_Package_Trust::path_matches_type( $path, $type ) ) {
			return false;
		}
		$slug = Olisec_Package_Trust::slug_of_path( $path );
		if ( '' === $slug ) {
			return false;
		}

		if ( Olisec_Package_Trust::in_wp_cli() ) {
			$expected = Olisec_Package_Trust::consume_expected( $type, $slug );
			if ( $expected ) {
				$note = '' !== $expected['note'] ? $expected['note'] : '—';
				Olisec_Activity_Log::log(
					'scan_expected_install',
					sprintf(
						/* translators: 1: package slug, 2: operator note, or an em dash when none was given. */
						__( 'Expected installation accepted (WP-CLI): %1$s, %2$s', 'oli-security' ),
						$slug,
						$note
					),
					array(
						'severity'    => 'info',
						'object_type' => $type,
						'object_id'   => $rel,
						'context'     => array(
							'slug' => $slug,
							'note' => $expected['note'],
							'user' => $expected['user'],
						),
					)
				);
				return true;
			}
		}

		if ( Olisec_Package_Trust::is_approved( $type, $slug ) && self::download_stays_on_wordpress_org( $package ) ) {
			Olisec_Activity_Log::log(
				'scan_approved_install',
				sprintf(
					/* translators: %s: package slug. */
					__( 'Approved package accepted from wordpress.org: %s. File checksums were not compared; only the download host was checked.', 'oli-security' ),
					$slug
				),
				array(
					'severity'    => 'info',
					'object_type' => $type,
					'object_id'   => $rel,
					'context'     => array(
						'slug'               => $slug,
						'checksums_compared' => false,
						'source'             => self::describe_source( $package ),
					),
				)
			);
			return true;
		}

		return false;
	}

	/**
	 * Screen where an administrator reviews a new installation. The URL carries no
	 * token and does not accept the finding.
	 *
	 * @return string
	 */
	public static function install_review_url() {
		return add_query_arg(
			array(
				'page' => 'oli-security',
				'tab'  => 'files',
				'type' => 'installed',
			),
			admin_url( 'options-general.php' )
		);
	}

	/**
	 * One open finding.
	 *
	 * @param int $id Finding ID.
	 * @return object|null
	 */
	public static function get_open_finding( $id ) {
		global $wpdb;
		$row = $wpdb->get_row( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
			$wpdb->prepare( 'SELECT * FROM %i WHERE id = %d AND status = %s', self::findings_table(), (int) $id, 'open' )
		);
		return $row ? $row : null;
	}

	/**
	 * Creates or refreshes the finding of a new package.
	 *
	 * @param string               $rel      Package path (directory or file).
	 * @param array<string, mixed> $details  Who, when, source.
	 * @param bool                 $notified Whether an alert was already sent for it.
	 * @return void
	 */
	private static function record_package_finding( $rel, array $details, $notified ) {
		global $wpdb;
		$abs     = self::abs_path( $rel );
		$scan_id = (int) get_option( 'olisec_last_scan_id', 0 );
		$state   = self::get_state();
		if ( $state && self::is_running() ) {
			$scan_id = (int) $state['id'];
		}
		$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table, upsert.
			$wpdb->prepare(
				'INSERT INTO %i (path_hash, kind, path, change_type, area, executable, hash, size, mtime, first_seen, scan_id, notified, status, details)
				VALUES (%s, %s, %s, %s, %s, 0, %s, 0, %d, %d, %d, %d, %s, %s)
				ON DUPLICATE KEY UPDATE status = VALUES(status), notified = VALUES(notified), details = VALUES(details), scan_id = VALUES(scan_id), first_seen = VALUES(first_seen), mtime = VALUES(mtime)',
				self::findings_table(),
				sha1( $rel ),
				'package',
				$rel,
				'installed',
				self::area_of( is_dir( $abs ) ? $rel . '/x' : $rel ),
				'',
				(int) @filemtime( $abs ), // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Package may vanish.
				time(),
				$scan_id,
				$notified ? 1 : 0,
				'open',
				(string) wp_json_encode( $details )
			)
		);
	}

	/**
	 * Top-level package of a path: plugin or theme folder (or single-file plugin), must-use
	 * plugin, or drop-in. Empty for other paths.
	 *
	 * @param string $rel Path as stored.
	 * @return string Package path as stored.
	 */
	public static function package_of( $rel ) {
		$abs   = wp_normalize_path( self::abs_path( $rel ) );
		$bases = array_merge( array( Olisec_Paths::plugins_dir(), Olisec_Paths::mu_plugins_dir() ), self::theme_dirs() );
		foreach ( $bases as $base ) {
			$base = untrailingslashit( wp_normalize_path( $base ) );
			if ( 0 === strpos( $abs, $base . '/' ) ) {
				$first = strtok( substr( $abs, strlen( $base ) + 1 ), '/' );
				return self::rel_path( $base . '/' . $first );
			}
		}
		if ( dirname( $abs ) === Olisec_Paths::content_dir() ) {
			if ( ! function_exists( '_get_dropins' ) ) {
				require_once Olisec_Paths::admin_include( 'plugin.php' );
			}
			if ( array_key_exists( wp_basename( $abs ), _get_dropins() ) ) {
				return $rel;
			}
		}
		return '';
	}

	/**
	 * During a scan: an added file in a package unknown to the baseline means the package
	 * itself is new (installed outside WordPress, e.g. over FTP).
	 *
	 * @param array  $state State (by reference).
	 * @param string $rel   Added file.
	 * @return void
	 */
	private static function detect_new_package( array &$state, $rel ) {
		global $wpdb;
		$package = self::package_of( $rel );
		if ( '' === $package ) {
			return;
		}
		$checked = isset( $state['packages'] ) ? (array) $state['packages'] : array();
		if ( isset( $checked[ $package ] ) || count( $checked ) > 1000 ) {
			return;
		}
		$checked[ $package ] = true;
		$state['packages']   = $checked;

		$known = $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
			$wpdb->prepare( 'SELECT path_hash FROM %i WHERE path = %s OR path LIKE %s LIMIT 1', self::baseline_table(), $package, $wpdb->esc_like( $package ) . '/%' )
		);
		if ( null !== $known ) {
			return;
		}
		$existing = $wpdb->get_row( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
			$wpdb->prepare( 'SELECT id, notified FROM %i WHERE path_hash = %s AND kind = %s', self::findings_table(), sha1( $package ), 'package' )
		);
		if ( $existing ) {
			$wpdb->update( self::findings_table(), array( 'scan_id' => (int) $state['id'] ), array( 'id' => (int) $existing->id ), array( '%d' ), array( '%d' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
			return;
		}
		self::record_package_finding(
			$package,
			array(
				'type'       => self::area_of( $rel ),
				'time'       => time(),
				'source'     => '',
				'user_id'    => 0,
				'user_login' => '',
				'via'        => 'scan',
				'ip'         => '',
			),
			false
		);
	}

	/**
	 * Details of a package finding.
	 *
	 * @param object $row Finding row.
	 * @return array<string, mixed>
	 */
	public static function package_details( $row ) {
		$details = isset( $row->details ) && is_string( $row->details ) ? json_decode( $row->details, true ) : null;
		return is_array( $details ) ? $details : array();
	}

	/**
	 * One-line description of who installed a package, when and from where.
	 *
	 * @param array<string, mixed> $details Details.
	 * @return string
	 */
	public static function describe_install( array $details ) {
		if ( isset( $details['via'] ) && 'scan' === $details['via'] ) {
			return __( 'Found by the file scan: installed outside WordPress (FTP, file manager, another tool). Who and how is unknown.', 'oli-security' );
		}
		$who = ! empty( $details['user_login'] ) ? (string) $details['user_login'] : ( isset( $details['via'] ) && 'wp-cli' === $details['via'] ? 'WP-CLI' : __( 'unknown user', 'oli-security' ) );
		return sprintf(
			/* translators: 1: username, 2: date, 3: source, 4: IP address. */
			__( 'Installed by %1$s on %2$s, source: %3$s, IP address: %4$s.', 'oli-security' ),
			$who,
			wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), isset( $details['time'] ) ? (int) $details['time'] : time() ),
			! empty( $details['source'] ) ? (string) $details['source'] : __( 'unknown', 'oli-security' ),
			! empty( $details['ip'] ) ? (string) $details['ip'] : '-'
		);
	}

	/**
	 * Emails the alert for a newly installed package right away.
	 *
	 * @param string               $rel     Package path.
	 * @param array<string, mixed> $details Details.
	 * @param bool                 $auto    Accepted automatically.
	 * @return bool
	 */
	private static function send_install_alert( $rel, array $details, $auto ) {
		$site  = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$lines = array(
			sprintf(
				/* translators: 1: plugin or theme, 2: site URL. */
				__( 'A new %1$s was installed on %2$s:', 'oli-security' ),
				'theme' === $details['type'] ? __( 'theme', 'oli-security' ) : __( 'plugin', 'oli-security' ),
				home_url( '/' )
			),
			'',
			'  ' . $rel,
			'  ' . self::describe_install( $details ),
			'',
		);
		if ( $auto ) {
			$lines[] = __( 'It was accepted automatically because the administrator who installed it had passed two-factor authentication. The setting "Accept installs by two-factor verified administrators" is on the File changes screen. It is off by default. When it is on, this alert is still sent.', 'oli-security' );
		} else {
			$lines[] = __( 'Its files are now part of the baseline, so later changes are detected, but the installation itself waits for your review.', 'oli-security' );
			$lines[] = '';
			$lines[] = __( 'Review and accept:', 'oli-security' );
			$lines[] = self::install_review_url();
			$lines[] = __( 'That link does not accept the installation. The screen asks you to sign in, and for two-factor authentication when that is on. The accept button has its own security check.', 'oli-security' );
			$lines[] = '';
			$lines[] = __( 'Installs by an administrator whose current session passed two-factor authentication can be accepted automatically. Turn on "Accept installs by two-factor verified administrators" on the File changes screen. The setting is off by default, and the alert is still sent when it is on.', 'oli-security' );
		}

		/** This filter is documented in includes/class-olisec-file-scanner.php */
		$email = apply_filters(
			'olisec_scan_alert_email',
			array(
				'to'      => self::recipients(),
				/* translators: 1: site name, 2: package path. */
				'subject' => sprintf( __( '[%1$s] New package installed: %2$s', 'oli-security' ), $site, wp_basename( $rel ) ),
				'message' => implode( "\n", $lines ),
			),
			array( 'install' => $details ),
			array( 'installed' => array( $rel => 1 ) )
		);
		if ( empty( $email['to'] ) ) {
			return false;
		}
		return wp_mail( $email['to'], $email['subject'], $email['message'] );
	}

	/**
	 * Core updated (manual or automatic).
	 *
	 * @return void
	 */
	public static function on_core_updated() {
		self::rebaseline( self::core_paths(), 'core update' );
	}

	/**
	 * Automatic updates finished (upgrader hooks normally fired already).
	 *
	 * @param array<string, array> $results Results by type.
	 * @return void
	 */
	public static function on_automatic_updates_complete( $results ) {
		if ( ! is_array( $results ) ) {
			return;
		}
		if ( ! empty( $results['core'] ) ) {
			self::on_core_updated();
		}
		$paths = empty( $results['translation'] ) ? array() : array( WP_LANG_DIR );
		foreach ( array( 'plugin', 'theme' ) as $type ) {
			foreach ( empty( $results[ $type ] ) ? array() : (array) $results[ $type ] as $result ) {
				if ( ! is_object( $result ) || empty( $result->item ) ) {
					continue;
				}
				if ( 'plugin' === $type && ! empty( $result->item->plugin ) ) {
					$paths[] = self::plugin_path( $result->item->plugin );
				} elseif ( 'theme' === $type && ! empty( $result->item->theme ) ) {
					$paths[] = get_theme_root( $result->item->theme ) . '/' . $result->item->theme;
				}
			}
		}
		if ( $paths ) {
			self::rebaseline( $paths, 'automatic update' );
		}
	}

	/**
	 * Plugin deleted.
	 *
	 * @param string $plugin  Plugin file.
	 * @param bool   $deleted Success.
	 * @return void
	 */
	public static function on_deleted_plugin( $plugin, $deleted ) {
		// After this plugin's own uninstall, nothing must be written back.
		if ( $deleted && plugin_basename( OLISEC_FILE ) !== $plugin ) {
			self::rebaseline( array( self::plugin_path( $plugin ) ), 'plugin delete' );
		}
	}

	/**
	 * Theme deleted.
	 *
	 * @param string $stylesheet Stylesheet.
	 * @param bool   $deleted    Success.
	 * @return void
	 */
	public static function on_deleted_theme( $stylesheet, $deleted ) {
		if ( $deleted ) {
			self::rebaseline( array( get_theme_root() . '/' . $stylesheet ), 'theme delete' );
		}
	}

	/*
	 * ------------------------------------------------------------------
	 * Scan lifecycle.
	 * ------------------------------------------------------------------
	 */

	/**
	 * Current scan state.
	 *
	 * @return array<string, mixed>|null
	 */
	public static function get_state() {
		$state = get_option( self::STATE );
		return is_array( $state ) ? $state : null;
	}

	/**
	 * Whether a scan is in progress.
	 *
	 * @return bool
	 */
	public static function is_running() {
		$state = self::get_state();
		return $state && ( time() - (int) $state['started'] ) < 12 * HOUR_IN_SECONDS;
	}

	/**
	 * Whether the baseline is empty.
	 *
	 * @return bool
	 */
	public static function baseline_is_empty() {
		global $wpdb;
		return null === $wpdb->get_var( $wpdb->prepare( 'SELECT path_hash FROM %i LIMIT 1', self::baseline_table() ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
	}

	/**
	 * Whether a baseline has been created before.
	 *
	 * The flag lives in an option, not in the baseline table, so emptying the table
	 * does not look like a first scan.
	 *
	 * @return bool
	 */
	public static function baseline_is_initialized() {
		return (bool) get_option( self::BASELINE_INITIALIZED );
	}

	/**
	 * Records that a baseline already exists, without sending email.
	 *
	 * Sites upgraded from 0.3.2 have rows in the baseline table and no marker. A later
	 * wipe of that table would otherwise look like a first scan. The call is safe to
	 * repeat: an empty table is left alone, and an existing marker is not replaced.
	 *
	 * @return void
	 */
	public static function adopt_existing_baseline() {
		if ( self::baseline_is_initialized() || self::baseline_is_empty() ) {
			return;
		}
		add_option( self::BASELINE_INITIALIZED, 1, '', false );
	}

	/**
	 * Starts a scan.
	 *
	 * @param bool $schedule Whether to schedule batches through WP-Cron.
	 * @return bool False when a scan is already running.
	 */
	public static function start( $schedule = true ) {
		if ( self::is_running() ) {
			return false;
		}

		self::adopt_existing_baseline();

		$roots = self::roots();
		$queue = array();
		foreach ( array_reverse( $roots ) as $root ) {
			// An excluded root (or one inside an excluded folder) keeps its executable files checked.
			if ( self::is_excluded( self::rel_path( $root['path'] ) ) ) {
				$root['mode']     = 'exec';
				$root['children'] = 'exec';
			}
			$queue[] = array( $root['path'], $root['recursive'], $root['mode'], 0, $root['children'] );
		}

		$state = array(
			'id'                         => (int) max( time(), (int) get_option( 'olisec_last_scan_id', 0 ) + 1 ),
			'started'                    => time(),
			'phase'                      => 'walk',
			'initial'                    => self::baseline_is_empty(),
			'recreate'                   => self::baseline_is_empty() && self::baseline_is_initialized(),
			'recreated_executables'      => array(),
			'recreated_executable_count' => 0,
			'queue'                      => $queue,
			'pending'                    => array(),
			'roots'                      => array_map( 'array_values', $roots ),
			'skip'                       => self::skip_dirs( $roots ),
			'scanned'                    => 0,
			'cursor'                     => '',
			'checksum_offset'            => 0,
			'checksums_done'             => false,
			'batches'                    => 0,
			'resolved'                   => 0,
			'incomplete'                 => array(
				'dirs'           => array(),
				'dir_count'      => 0,
				'large'          => array(),
				'large_count'    => 0,
				'unreadable'     => 0,
				'checksum_error' => false,
			),
		);

		update_option( 'olisec_last_scan_id', $state['id'], false );
		update_option( self::STATE, $state, false );

		if ( $schedule ) {
			wp_schedule_single_event( time(), 'olisec_scan_batch', array( $state['id'], 0 ) );
		}

		return true;
	}

	/**
	 * Cron: scheduled scan start.
	 *
	 * @return void
	 */
	public static function cron_start() {
		if ( Olisec_Settings::get( 'scan_enabled' ) ) {
			self::start( true );
		}
	}

	/**
	 * Cron: one batch, then reschedules itself until done.
	 *
	 * @return void
	 */
	public static function cron_batch() {
		if ( ! self::acquire_lock() ) {
			return;
		}

		$state = self::get_state();
		if ( ! $state ) {
			self::release_lock();
			return;
		}

		$done = self::run_batch();
		self::release_lock();

		if ( ! $done ) {
			$state = self::get_state();
			wp_schedule_single_event( time(), 'olisec_scan_batch', array( (int) $state['id'], (int) $state['batches'] ) );
		}
	}

	/**
	 * Runs a complete scan synchronously (WP-CLI and tests).
	 *
	 * @return array<string, mixed>|false Summary, or false if another process holds the lock.
	 */
	public static function run_now() {
		if ( ! self::get_state() ) {
			self::start( false );
		}
		if ( ! self::acquire_lock() ) {
			return false;
		}
		do {
			$done = self::run_batch( 3600 );
		} while ( ! $done );
		self::release_lock();

		return get_option( self::LAST );
	}

	/**
	 * Acquires the scan lock (stale locks expire after 10 minutes).
	 *
	 * @return bool
	 */
	private static function acquire_lock() {
		if ( add_option( self::LOCK, time(), '', false ) ) {
			return true;
		}
		$since = (int) get_option( self::LOCK );
		if ( time() - $since > 10 * MINUTE_IN_SECONDS ) {
			update_option( self::LOCK, time(), false );
			return true;
		}
		return false;
	}

	/**
	 * Releases the scan lock.
	 *
	 * @return void
	 */
	private static function release_lock() {
		delete_option( self::LOCK );
	}

	/**
	 * Processes one batch within a time budget.
	 *
	 * Every batch makes progress, even with a zero budget.
	 *
	 * @param int|null $budget Seconds; defaults to the olisec_scan_time_budget filter (20).
	 * @return bool True when the scan is complete.
	 */
	public static function run_batch( $budget = null ) {
		$state = self::get_state();
		if ( ! $state ) {
			return true;
		}

		if ( null === $budget ) {
			/**
			 * Filters the time budget of one scan batch, in seconds.
			 *
			 * @param int $budget Seconds.
			 */
			$budget = max( 1, (int) apply_filters( 'olisec_scan_time_budget', 20 ) );
		}
		$deadline = microtime( true ) + max( 0, (int) $budget );
		$first    = $state['phase'];
		++$state['batches'];

		$phases = array(
			'walk'      => 'walk',
			'removed'   => 'detect_removed',
			'checksums' => 'verify_checksums',
			'cleanup'   => 'cleanup',
		);
		foreach ( $phases as $phase => $method ) {
			if ( $phase === $state['phase'] && ( $phase === $first || microtime( true ) < $deadline ) ) {
				self::$method( $state, $deadline );
			}
		}

		if ( 'done' === $state['phase'] ) {
			self::finish( $state );
			return true;
		}

		update_option( self::STATE, $state, false );
		return false;
	}

	/**
	 * Maximum entries read from one directory.
	 *
	 * @return int
	 */
	private static function max_dir_entries() {
		/**
		 * Filters the maximum number of entries read from a single directory. Larger
		 * directories are only partly checked and the scan is reported as incomplete.
		 *
		 * @param int $max Entries. Default 100000.
		 */
		return max( 1, (int) apply_filters( 'olisec_scan_max_dir_entries', 100000 ) );
	}

	/**
	 * Marks a directory as not fully checked.
	 *
	 * @param array  $state State (by reference).
	 * @param string $dir   Absolute path.
	 * @return void
	 */
	private static function mark_partial_dir( array &$state, $dir ) {
		$rel = self::rel_path( $dir );
		if ( ! in_array( $rel, $state['incomplete']['dirs'], true ) ) {
			++$state['incomplete']['dir_count'];
			// All of them are needed to keep their files from being reported as removed.
			$state['incomplete']['dirs'][] = $rel;
		}
	}

	/**
	 * Walks the directory queue, reading directories in chunks.
	 *
	 * Queue entries are [ path, recursive, mode, offset ]. A directory is read CHUNK
	 * entries at a time; its continuation is queued below its subdirectories, so the
	 * state stays small however many files a directory holds.
	 *
	 * @param array $state    State (by reference).
	 * @param float $deadline Deadline.
	 * @return void
	 */
	private static function walk( array &$state, $deadline ) {
		$cap  = self::max_dir_entries();
		$skip = array_fill_keys( isset( $state['skip'] ) ? (array) $state['skip'] : array(), true );
		do {
			if ( ! empty( $state['pending'] ) ) {
				$slice             = array_splice( $state['pending'], 0, 100 );
				$state['scanned'] += count( $slice );
				self::process_files( $state, $slice );
				continue;
			}

			if ( empty( $state['queue'] ) ) {
				$state['phase'] = 'removed';
				return;
			}

			$item                                     = array_pop( $state['queue'] );
			list( $path, $recursive, $mode, $offset ) = $item;
			$children                                 = isset( $item[4] ) ? $item[4] : $mode;

			if ( is_file( $path ) ) {
				$state['pending'][] = array( $path, $mode );
				continue;
			}

			$handle = @opendir( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Missing directories are expected (removed roots).
			if ( false === $handle ) {
				if ( file_exists( $path ) ) {
					++$state['incomplete']['unreadable'];
					self::mark_partial_dir( $state, $path );
				}
				continue;
			}

			$index   = 0;
			$taken   = 0;
			$more    = false;
			$subdirs = array();
			while ( false !== ( $entry = readdir( $handle ) ) ) { // phpcs:ignore WordPress.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition, Generic.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition -- Standard readdir loop.
				if ( '.' === $entry || '..' === $entry || $index++ < $offset ) {
					continue;
				}
				if ( $taken >= self::CHUNK ) {
					$more = true;
					break;
				}
				if ( $offset + $taken >= $cap ) {
					self::mark_partial_dir( $state, $path );
					break;
				}
				++$taken;

				$full = $path . '/' . $entry;
				if ( is_dir( $full ) ) {
					if ( $recursive && ! is_link( $full ) && ! isset( $skip[ $full ] ) ) {
						// Excluded folders are still walked for executable files.
						$sub_mode  = self::dir_matches_exclude( self::rel_path( $full ) ) ? 'exec' : $children;
						$subdirs[] = array( $full, true, $sub_mode, 0, $sub_mode );
					}
					continue;
				}
				if ( ! is_file( $full ) ) {
					continue;
				}
				if ( 'wp-config.php' === $entry && untrailingslashit( Olisec_Paths::root() ) === $path ) {
					continue; // Handled by its own root.
				}
				if ( ! self::wanted_file( $entry, $mode ) ) {
					continue;
				}
				$state['pending'][] = array( $full, $mode );
			}
			closedir( $handle );

			if ( $more ) {
				$state['queue'][] = array( $path, $recursive, $mode, $offset + $taken, $children );
			}
			foreach ( array_reverse( $subdirs ) as $subdir ) {
				$state['queue'][] = $subdir;
			}
		} while ( microtime( true ) < $deadline );
	}

	/**
	 * Hashes files and compares them with the baseline. The first scan writes every file
	 * into the baseline and raises no finding, except a non-trivial executable in
	 * uploads, which is reported. When the table is empty but a baseline was created
	 * before, other files are written into the new baseline and those upload
	 * executables stay open findings, listed in a "baseline recreated" alert, until an
	 * administrator accepts them. Comment-only index.php files and deny-only .htaccess
	 * files in executable-only folders are baselined without a finding on every scan.
	 * Other differences become findings.
	 *
	 * @param array                              $state State (by reference).
	 * @param array<int, array{0: string, 1: string}> $files [ absolute path, mode ].
	 * @return void
	 */
	private static function process_files( array &$state, array $files ) {
		global $wpdb;

		$items = array();
		foreach ( $files as $file ) {
			$rel                   = self::rel_path( $file[0] );
			$items[ sha1( $rel ) ] = array(
				'file' => $file[0],
				'rel'  => $rel,
				'mode' => isset( $file[1] ) ? $file[1] : 'all',
			);
		}
		if ( ! $items ) {
			return;
		}

		$existing = self::baseline_rows( array_keys( $items ) );
		$seen     = array();

		foreach ( $items as $path_hash => $item ) {
			$large   = false;
			$current = self::hash_file( $item['file'], $large );
			if ( null === $current ) {
				++$state['incomplete']['unreadable'];
				$seen[] = $path_hash;
				continue;
			}
			if ( $large ) {
				++$state['incomplete']['large_count'];
				if ( count( $state['incomplete']['large'] ) < self::MAX_LISTED ) {
					$state['incomplete']['large'][] = $item['rel'];
				}
			}

			// Protection placeholders are recorded, never reported, whichever folder they sit in.
			if ( 'exec' === $item['mode'] && self::is_benign_protection_file( $item['file'] ) ) {
				self::set_baseline( $item['rel'], $current['hash'], $current['size'], $current['mtime'], $state['id'] );
				$seen[] = $path_hash;
				continue;
			}

			if ( ! isset( $existing[ $path_hash ] ) ) {
				$upload_executable = 'uploads' === self::area_of( $item['rel'] ) && self::is_executable_path( $item['rel'] );
				// A first scan and a rebuilt baseline both leave non-trivial upload executables open.
				if ( ! empty( $state['initial'] ) && $upload_executable ) {
					self::record_finding( $state['id'], $item['rel'], 'added', $current['hash'], $current['size'], $current['mtime'] );
					if ( ! empty( $state['recreate'] ) ) {
						++$state['recreated_executable_count'];
						if ( count( $state['recreated_executables'] ) < self::EMAIL_LIMIT ) {
							$state['recreated_executables'][] = $item['rel'];
						}
					}
				} elseif ( ! empty( $state['initial'] ) ) {
					self::set_baseline( $item['rel'], $current['hash'], $current['size'], $current['mtime'], $state['id'] );
				} else {
					self::record_finding( $state['id'], $item['rel'], 'added', $current['hash'], $current['size'], $current['mtime'] );
					self::detect_new_package( $state, $item['rel'] );
				}
				continue;
			}

			$seen[] = $path_hash;
			if ( ! hash_equals( (string) $existing[ $path_hash ]->hash, $current['hash'] ) ) {
				self::record_finding( $state['id'], $item['rel'], 'modified', $current['hash'], $current['size'], $current['mtime'] );
			}
		}

		if ( $seen ) {
			$placeholders = implode( ',', array_fill( 0, count( $seen ), '%s' ) );
			$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
				$wpdb->prepare( "UPDATE %i SET scan_id = %d WHERE path_hash IN ($placeholders)", array_merge( array( self::baseline_table(), $state['id'] ), $seen ) ) // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- Placeholders only.
			);
		}
	}

	/**
	 * Reports baseline files not seen during this scan. Baseline rows are kept (the file
	 * may come back) unless they left the scanned roots.
	 *
	 * @param array $state    State (by reference).
	 * @param float $deadline Deadline.
	 * @return void
	 */
	private static function detect_removed( array &$state, $deadline ) {
		global $wpdb;
		$table = self::baseline_table();

		do {
			$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
				$wpdb->prepare( 'SELECT path_hash, path, hash, size, mtime FROM %i WHERE scan_id <> %d AND path_hash > %s ORDER BY path_hash LIMIT 500', $table, $state['id'], $state['cursor'] )
			);

			if ( empty( $rows ) ) {
				$state['phase']  = Olisec_Settings::get( 'scan_core_checksums' ) && Olisec_Settings::get( 'scan_core' ) ? 'checksums' : 'cleanup';
				$state['cursor'] = '';
				return;
			}

			foreach ( $rows as $row ) {
				$state['cursor'] = $row->path_hash;
				if ( self::is_under( $row->path, (array) $state['incomplete']['dirs'] ) ) {
					continue;
				}
				// Out of scope (roots or excludes changed), or an accepted script deleted from uploads.
				if ( ! self::in_scope( $row->path, $state ) || 'uploads' === self::area_of( $row->path ) ) {
					$wpdb->delete( $table, array( 'path_hash' => $row->path_hash ), array( '%s' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
					self::delete_findings( array( $row->path_hash ) );
					continue;
				}
				self::record_finding( $state['id'], $row->path, 'removed', $row->hash, (int) $row->size, (int) $row->mtime );
			}
		} while ( microtime( true ) < $deadline );
	}

	/**
	 * Optional: compares core files with official checksums (WordPress.org request).
	 *
	 * @param array $state    State (by reference).
	 * @param float $deadline Deadline.
	 * @return void
	 */
	private static function verify_checksums( array &$state, $deadline ) {
		$checksums = self::get_core_checksums();
		if ( ! $checksums ) {
			$state['incomplete']['checksum_error'] = true;
			$state['phase']                        = 'cleanup';
			return;
		}

		$files  = array_keys( $checksums );
		$total  = count( $files );
		$offset = (int) $state['checksum_offset'];

		while ( $offset < $total ) {
			if ( $offset > (int) $state['checksum_offset'] && microtime( true ) >= $deadline ) {
				break;
			}
			$file = $files[ $offset ];
			++$offset;

			if ( 0 === strpos( $file, 'wp-content/' ) ) {
				continue;
			}
			$abs = Olisec_Paths::root() . $file;
			if ( ! is_file( $abs ) ) {
				continue;
			}
			$md5 = (string) md5_file( $abs );
			if ( ! hash_equals( (string) $checksums[ $file ], $md5 ) ) {
				self::record_finding( $state['id'], $file, 'core', $md5, (int) filesize( $abs ), (int) filemtime( $abs ) );
			}
		}

		$state['checksum_offset'] = $offset;
		if ( $offset >= $total ) {
			$state['checksums_done'] = true;
			$state['phase']          = 'cleanup';
		}
	}

	/**
	 * Removes findings not confirmed by this scan (file restored, or deleted again),
	 * except in directories the scan could not fully read.
	 *
	 * @param array $state    State (by reference).
	 * @param float $deadline Deadline.
	 * @return void
	 */
	private static function cleanup( array &$state, $deadline ) {
		global $wpdb;
		$table = self::findings_table();

		do {
			$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
				$wpdb->prepare( 'SELECT id, kind, path FROM %i WHERE scan_id <> %d AND id > %d ORDER BY id LIMIT 500', $table, $state['id'], (int) $state['cursor'] )
			);
			if ( empty( $rows ) ) {
				$state['phase'] = 'done';
				return;
			}

			$stale = array();
			foreach ( $rows as $row ) {
				$state['cursor'] = (int) $row->id;
				if ( 'package' === $row->kind ) {
					// Waits for review as long as the package is there.
					if ( file_exists( self::abs_path( $row->path ) ) ) {
						continue;
					}
				} elseif ( 'checksum' === $row->kind ? empty( $state['checksums_done'] ) : self::is_under( $row->path, (array) $state['incomplete']['dirs'] ) ) {
					continue;
				}
				$stale[] = (int) $row->id;
			}
			if ( $stale ) {
				$state['resolved'] += count( $stale );
				$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
					$wpdb->prepare( 'DELETE FROM %i WHERE id IN (' . implode( ',', array_fill( 0, count( $stale ), '%d' ) ) . ')', array_merge( array( $table ), $stale ) ) // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- Placeholders only.
				);
			}
		} while ( microtime( true ) < $deadline );
	}

	/**
	 * Fetches (and caches for a day) official core checksums.
	 *
	 * @return array<string, string>
	 */
	public static function get_core_checksums() {
		$version = get_bloginfo( 'version' );
		$locale  = get_locale();
		$key     = 'olisec_core_checksums_' . md5( $version . $locale );
		$cached  = get_transient( $key );
		if ( is_array( $cached ) ) {
			return $cached;
		}

		require_once Olisec_Paths::admin_include( 'update.php' );
		$checksums = get_core_checksums( $version, $locale );
		if ( ! is_array( $checksums ) && 'en_US' !== $locale ) {
			$checksums = get_core_checksums( $version, 'en_US' );
		}
		if ( ! is_array( $checksums ) ) {
			return array();
		}

		set_transient( $key, $checksums, DAY_IN_SECONDS );
		return $checksums;
	}

	/*
	 * ------------------------------------------------------------------
	 * Findings.
	 * ------------------------------------------------------------------
	 */

	/**
	 * Placeholder values for the fixed findings filter:
	 * `status = %s AND ( %s = '' OR change_type = %s ) AND ( %s = '' OR area = %s )
	 * AND ( %d = 0 OR executable = 1 ) AND ( %d = 0 OR notified = 0 )`.
	 *
	 * @param array<string, mixed> $args { type, area, executable, new }.
	 * @return array<int, mixed>
	 */
	private static function findings_filter( array $args ) {
		$type = ! empty( $args['type'] ) && in_array( $args['type'], self::TYPES, true ) ? (string) $args['type'] : '';
		$area = ! empty( $args['area'] ) ? sanitize_key( $args['area'] ) : '';
		return array( 'open', $type, $type, $area, $area, empty( $args['executable'] ) ? 0 : 1, empty( $args['new'] ) ? 0 : 1 );
	}

	/**
	 * Open findings, executable files first.
	 *
	 * @param array<string, mixed> $args { type, area, executable, new, per_page, paged }.
	 * @return array{items: object[], total: int}
	 */
	public static function query_findings( array $args = array() ) {
		global $wpdb;
		$args     = wp_parse_args(
			$args,
			array(
				'per_page' => 50,
				'paged'    => 1,
			)
		);
		$per_page = max( 1, min( 5000, (int) $args['per_page'] ) );
		$offset   = ( max( 1, (int) $args['paged'] ) - 1 ) * $per_page;
		$table    = self::findings_table();

		list( $status, $type, $type_check, $area, $area_check, $exec, $new ) = self::findings_filter( $args );

		$total = (int) $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
			$wpdb->prepare(
				"SELECT COUNT(*) FROM %i WHERE status = %s AND ( %s = '' OR change_type = %s ) AND ( %s = '' OR area = %s ) AND ( %d = 0 OR executable = 1 ) AND ( %d = 0 OR notified = 0 )",
				$table,
				$status,
				$type,
				$type_check,
				$area,
				$area_check,
				$exec,
				$new
			)
		);
		$items = (array) $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
			$wpdb->prepare(
				"SELECT * FROM %i WHERE status = %s AND ( %s = '' OR change_type = %s ) AND ( %s = '' OR area = %s ) AND ( %d = 0 OR executable = 1 ) AND ( %d = 0 OR notified = 0 ) ORDER BY change_type = 'installed' DESC, executable DESC, FIELD(change_type, 'installed', 'added', 'modified', 'removed', 'core'), path LIMIT %d OFFSET %d",
				$table,
				$status,
				$type,
				$type_check,
				$area,
				$area_check,
				$exec,
				$new,
				$per_page,
				$offset
			)
		);

		return array(
			'items' => $items,
			'total' => $total,
		);
	}

	/**
	 * Totals of open findings.
	 *
	 * @param bool $only_new Only findings not emailed yet.
	 * @return array<string, int> added, modified, removed, core, executable, uploads, total.
	 */
	public static function finding_counts( $only_new = false ) {
		global $wpdb;
		$counts = array_fill_keys( array_merge( self::TYPES, array( 'executable', 'uploads', 'total' ) ), 0 );
		$rows   = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
			$wpdb->prepare(
				'SELECT change_type, executable, area, COUNT(*) AS n FROM %i WHERE status = %s AND notified <= %d GROUP BY change_type, executable, area',
				self::findings_table(),
				'open',
				$only_new ? 0 : 1
			)
		);
		foreach ( (array) $rows as $row ) {
			$n = (int) $row->n;
			if ( isset( $counts[ $row->change_type ] ) ) {
				$counts[ $row->change_type ] += $n;
			}
			$counts['executable'] += $row->executable ? $n : 0;
			$counts['uploads']    += 'uploads' === $row->area ? $n : 0;
			$counts['total']      += $n;
		}
		return $counts;
	}

	/**
	 * Accepts findings: the reported state becomes the baseline.
	 *
	 * @param int[] $ids Finding IDs.
	 * @return int Number accepted.
	 */
	public static function accept_findings( array $ids ) {
		global $wpdb;
		$ids = array_values( array_filter( array_map( 'absint', $ids ) ) );
		if ( ! $ids ) {
			return 0;
		}

		$table    = self::findings_table();
		$accepted = array();
		foreach ( array_chunk( $ids, 200 ) as $chunk ) {
			$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
				$wpdb->prepare( 'SELECT * FROM %i WHERE status = %s AND id IN (' . implode( ',', array_fill( 0, count( $chunk ), '%d' ) ) . ')', array_merge( array( $table, 'open' ), $chunk ) ) // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- Placeholders only.
			);
			foreach ( (array) $rows as $row ) {
				if ( 'package' === $row->kind ) {
					// Accepting a package accepts the files it brought, not later changes to them.
					$files = $wpdb->get_col( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
						$wpdb->prepare( 'SELECT id FROM %i WHERE kind = %s AND status = %s AND change_type = %s AND ( path = %s OR path LIKE %s )', $table, 'file', 'open', 'added', $row->path, $wpdb->esc_like( $row->path ) . '/%' )
					);
					$wpdb->delete( $table, array( 'id' => $row->id ), array( '%d' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
					if ( $files ) {
						self::accept_findings( array_map( 'intval', $files ) );
					}
				} elseif ( 'checksum' === $row->kind ) {
					// Stays recorded so that a later change of the file is reported again.
					$wpdb->update( $table, array( 'status' => 'accepted' ), array( 'id' => $row->id ), array( '%s' ), array( '%d' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
				} else {
					if ( 'removed' === $row->change_type ) {
						$wpdb->delete( self::baseline_table(), array( 'path_hash' => $row->path_hash ), array( '%s' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
					} else {
						self::set_baseline( $row->path, $row->hash, (int) $row->size, (int) $row->mtime, (int) $row->scan_id );
					}
					$wpdb->delete( $table, array( 'id' => $row->id ), array( '%d' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
				}
				$accepted[] = $row->change_type . ': ' . $row->path;
			}
		}

		if ( $accepted ) {
			Olisec_Activity_Log::log(
				'scan_findings_accepted',
				sprintf(
					/* translators: %d: number of files. */
					_n( '%d file change accepted as expected.', '%d file changes accepted as expected.', count( $accepted ), 'oli-security' ),
					count( $accepted )
				),
				array( 'context' => array( 'paths' => array_slice( $accepted, 0, 100 ) ) )
			);
		}
		return count( $accepted );
	}

	/**
	 * Accepts every open finding matching filters.
	 *
	 * @param array<string, mixed> $args { type, area, executable }.
	 * @return int Number accepted.
	 */
	public static function accept_all( array $args = array() ) {
		global $wpdb;
		list( $status, $type, $type_check, $area, $area_check, $exec, $new ) = self::findings_filter( $args );

		$ids = $wpdb->get_col( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
			$wpdb->prepare(
				"SELECT id FROM %i WHERE status = %s AND ( %s = '' OR change_type = %s ) AND ( %s = '' OR area = %s ) AND ( %d = 0 OR executable = 1 ) AND ( %d = 0 OR notified = 0 )",
				self::findings_table(),
				$status,
				$type,
				$type_check,
				$area,
				$area_check,
				$exec,
				$new
			)
		);
		return self::accept_findings( array_map( 'intval', (array) $ids ) );
	}

	/*
	 * ------------------------------------------------------------------
	 * Results.
	 * ------------------------------------------------------------------
	 */

	/**
	 * Completes a scan: summary, activity log and alert email for new findings.
	 *
	 * @param array $state State.
	 * @return void
	 */
	private static function finish( array $state ) {
		global $wpdb;

		$counts     = self::finding_counts();
		$new_counts = self::finding_counts( true );
		$incomplete = $state['incomplete'];
		$complete   = 0 === (int) $incomplete['dir_count'] && 0 === (int) $incomplete['large_count'] && 0 === (int) $incomplete['unreadable'] && empty( $incomplete['checksum_error'] );

		if ( ! $complete ) {
			$status = 'incomplete';
		} elseif ( $counts['total'] > 0 ) {
			$status = 'needs_review';
		} else {
			$status = 'clean';
		}

		$summary = array(
			'id'         => $state['id'],
			'started'    => $state['started'],
			'finished'   => time(),
			'initial'    => (bool) $state['initial'],
			'scanned'    => (int) $state['scanned'],
			'status'     => $status,
			'complete'   => $complete,
			'counts'     => $counts,
			'new'        => $new_counts,
			'resolved'   => (int) $state['resolved'],
			'incomplete' => array(
				'dirs'           => array_slice( (array) $incomplete['dirs'], 0, self::MAX_LISTED ),
				'dir_count'      => (int) $incomplete['dir_count'],
				'large'          => (array) $incomplete['large'],
				'large_count'    => (int) $incomplete['large_count'],
				'unreadable'     => (int) $incomplete['unreadable'],
				'checksum_error' => ! empty( $incomplete['checksum_error'] ),
			),
		);

		$new_items = array();
		if ( $new_counts['total'] > 0 ) {
			foreach ( self::TYPES as $type ) {
				if ( $new_counts[ $type ] > 0 ) {
					$found              = self::query_findings(
						array(
							'type'     => $type,
							'new'      => true,
							'per_page' => self::EMAIL_LIMIT,
						)
					);
					$new_items[ $type ] = wp_list_pluck( $found['items'], 'executable', 'path' );
				}
			}
		}

		update_option( self::LAST, $summary, false );
		delete_option( self::STATE );

		if ( $state['resolved'] > 0 ) {
			Olisec_Activity_Log::log(
				'scan_resolved',
				/* translators: %d: number of findings. */
				sprintf( _n( '%d earlier finding no longer applies (file restored or deleted again).', '%d earlier findings no longer apply (files restored or deleted again).', $state['resolved'], 'oli-security' ), $state['resolved'] ),
				array(
					'user' => 0,
					'ip'   => '',
				)
			);
		}

		if ( ! $complete ) {
			Olisec_Activity_Log::log(
				'scan_incomplete',
				implode( ' ', self::incomplete_reasons( $summary ) ),
				array(
					'user'    => 0,
					'ip'      => '',
					'context' => $summary['incomplete'],
				)
			);
		}

		if ( ! empty( $state['initial'] ) && ! self::baseline_is_empty() ) {
			update_option( self::BASELINE_INITIALIZED, '1', false );
		}

		if ( ! empty( $state['recreate'] ) ) {
			$exec_count = isset( $state['recreated_executable_count'] ) ? (int) $state['recreated_executable_count'] : 0;
			$recorded   = sprintf(
				/* translators: %d: number of files recorded in the new baseline. */
				_n( '%d file', '%d files', (int) $summary['scanned'], 'oli-security' ),
				(int) $summary['scanned']
			);
			$left_open = sprintf(
				/* translators: %d: number of executable files in uploads left open. */
				_n( '%d executable file in uploads was left open', '%d executable files in uploads were left open', $exec_count, 'oli-security' ),
				$exec_count
			);
			Olisec_Activity_Log::log(
				'scan_baseline_recreated',
				sprintf(
					/* translators: 1: file count, with its noun. 2: upload executable count, with its noun. */
					__( 'Baseline recreated: %1$s. %2$s.', 'oli-security' ),
					$recorded,
					$left_open
				),
				array(
					'user' => 0,
					'ip'   => '',
				)
			);
			self::send_baseline_recreated( $state );
			if ( $new_counts['total'] > 0 ) {
				$wpdb->query( $wpdb->prepare( 'UPDATE %i SET notified = 1 WHERE status = %s AND notified = 0', self::findings_table(), 'open' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
			}
		} elseif ( ! empty( $state['initial'] ) ) {
			Olisec_Activity_Log::log(
				'scan_baseline_created',
				sprintf(
					/* translators: %d: number of files. */
					__( 'Baseline created: %d files.', 'oli-security' ),
					$summary['scanned']
				),
				array(
					'user' => 0,
					'ip'   => '',
				)
			);
			// Checksums stay listed. Only non-trivial upload executables are emailed on the first scan.
			if ( $new_counts['uploads'] > 0 ) {
				self::log_new_findings( $new_counts, $new_items );
				self::send_alert( $summary, $new_items );
			}
			if ( $new_counts['total'] > 0 ) {
				$wpdb->query( $wpdb->prepare( 'UPDATE %i SET notified = 1 WHERE status = %s AND notified = 0', self::findings_table(), 'open' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
			}
		} elseif ( $new_counts['total'] > 0 ) {
			self::log_new_findings( $new_counts, $new_items );
			self::send_alert( $summary, $new_items );
			$wpdb->query( $wpdb->prepare( 'UPDATE %i SET notified = 1 WHERE status = %s AND notified = 0', self::findings_table(), 'open' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
		} elseif ( $complete ) {
			if ( $counts['total'] > 0 ) {
				/* translators: 1: number of files, 2: number of findings. */
				$message = sprintf( __( 'File scan completed: %1$d files, no new changes, %2$d findings still waiting for review.', 'oli-security' ), $summary['scanned'], $counts['total'] );
			} else {
				/* translators: %d: number of files. */
				$message = sprintf( __( 'File scan completed, no unexpected changes in %d files.', 'oli-security' ), $summary['scanned'] );
			}
			Olisec_Activity_Log::log(
				'scan_completed',
				$message,
				array(
					'user' => 0,
					'ip'   => '',
				)
			);
		}

		/**
		 * Fires when a file scan completes.
		 *
		 * @param array $summary Summary.
		 */
		do_action( 'olisec_scan_complete', $summary );
	}

	/**
	 * Human readable reasons why a scan is incomplete.
	 *
	 * @param array<string, mixed> $summary Summary.
	 * @return string[]
	 */
	public static function incomplete_reasons( array $summary ) {
		$info    = isset( $summary['incomplete'] ) ? (array) $summary['incomplete'] : array();
		$reasons = array();
		if ( ! empty( $info['dir_count'] ) ) {
			$reasons[] = sprintf(
				/* translators: 1: number of directories, 2: list of directories. */
				_n( '%1$d directory was only partly checked (too many entries, or unreadable): %2$s.', '%1$d directories were only partly checked (too many entries, or unreadable): %2$s.', (int) $info['dir_count'], 'oli-security' ),
				(int) $info['dir_count'],
				implode( ', ', (array) $info['dirs'] )
			);
		}
		if ( ! empty( $info['large_count'] ) ) {
			$reasons[] = sprintf(
				/* translators: 1: number of files, 2: list of files. */
				_n( '%1$d file is too large to be hashed; only its size and date are compared: %2$s.', '%1$d files are too large to be hashed; only their size and date are compared: %2$s.', (int) $info['large_count'], 'oli-security' ),
				(int) $info['large_count'],
				implode( ', ', (array) $info['large'] )
			);
		}
		if ( ! empty( $info['unreadable'] ) ) {
			/* translators: %d: number of files or directories. */
			$reasons[] = sprintf( _n( '%d file or directory could not be read.', '%d files or directories could not be read.', (int) $info['unreadable'], 'oli-security' ), (int) $info['unreadable'] );
		}
		if ( ! empty( $info['checksum_error'] ) ) {
			$reasons[] = __( 'The official core checksums could not be downloaded.', 'oli-security' );
		}
		return $reasons;
	}

	/**
	 * Labels of change types.
	 *
	 * @return array<string, string>
	 */
	public static function type_labels() {
		return array(
			'installed' => __( 'New plugins, themes or drop-ins', 'oli-security' ),
			'added'     => __( 'Added files', 'oli-security' ),
			'modified'  => __( 'Modified files', 'oli-security' ),
			'removed'   => __( 'Removed files', 'oli-security' ),
			'core'      => __( 'Core files not matching official checksums', 'oli-security' ),
		);
	}

	/**
	 * Alert recipients.
	 *
	 * @return string[]
	 */
	public static function recipients() {
		if ( ! Olisec_Settings::get( 'scan_enabled' ) ) {
			return array();
		}
		return self::alert_recipients();
	}

	/**
	 * Addresses selected for alerts, ignoring whether scheduled scanning is on.
	 *
	 * `none` sends nothing. `admin` is the site administration email. `custom` is the
	 * saved list and is never replaced with the administration email when it is empty.
	 *
	 * @return string[]
	 */
	public static function alert_recipients() {
		$mode = (string) Olisec_Settings::get( 'scan_alert_mode' );
		if ( 'custom' === $mode ) {
			$emails = array();
			foreach ( (array) Olisec_Settings::get( 'scan_recipients' ) as $email ) {
				$email = sanitize_email( (string) $email );
				if ( is_email( $email ) ) {
					$emails[] = $email;
				}
			}
			return array_values( array_unique( $emails ) );
		}
		if ( 'admin' === $mode ) {
			$admin = sanitize_email( (string) get_option( 'admin_email' ) );
			return is_email( $admin ) ? array( $admin ) : array();
		}
		return array();
	}

	/**
	 * One singular or plural phrase per counter that is not zero, joined by a comma.
	 *
	 * @param array<string, int> $counts Finding counts.
	 * @return string
	 */
	public static function format_change_counts( array $counts ) {
		$parts      = array();
		$installed  = isset( $counts['installed'] ) ? (int) $counts['installed'] : 0;
		$added      = isset( $counts['added'] ) ? (int) $counts['added'] : 0;
		$modified   = isset( $counts['modified'] ) ? (int) $counts['modified'] : 0;
		$removed    = isset( $counts['removed'] ) ? (int) $counts['removed'] : 0;
		$core       = isset( $counts['core'] ) ? (int) $counts['core'] : 0;
		$executable = isset( $counts['executable'] ) ? (int) $counts['executable'] : 0;

		if ( $installed > 0 ) {
			$parts[] = sprintf(
				/* translators: %d: number of packages. */
				_n( '%d new plugin, theme or drop-in', '%d new plugins, themes or drop-ins', $installed, 'oli-security' ),
				$installed
			);
		}
		if ( $added > 0 ) {
			$parts[] = sprintf(
				/* translators: %d: number of files. */
				_n( '%d added', '%d added', $added, 'oli-security' ),
				$added
			);
		}
		if ( $modified > 0 ) {
			$parts[] = sprintf(
				/* translators: %d: number of files. */
				_n( '%d modified', '%d modified', $modified, 'oli-security' ),
				$modified
			);
		}
		if ( $removed > 0 ) {
			$parts[] = sprintf(
				/* translators: %d: number of files. */
				_n( '%d removed', '%d removed', $removed, 'oli-security' ),
				$removed
			);
		}
		if ( $core > 0 ) {
			$parts[] = sprintf(
				/* translators: %d: number of files. */
				_n( '%d core checksum mismatch', '%d core checksum mismatches', $core, 'oli-security' ),
				$core
			);
		}
		if ( $executable > 0 ) {
			$parts[] = sprintf(
				/* translators: %d: number of files. */
				_n( '%d executable file', '%d executable files', $executable, 'oli-security' ),
				$executable
			);
		}
		return implode( ', ', $parts );
	}

	/**
	 * Writes the activity-log lines for a batch of new findings.
	 *
	 * @param array<string, int>                  $new_counts Counts of new findings.
	 * @param array<string, array<string, mixed>> $new_items  Type => [ path => executable ].
	 * @return void
	 */
	private static function log_new_findings( array $new_counts, array $new_items ) {
		$context = array();
		foreach ( $new_items as $type => $paths ) {
			$context[ $type ] = array_keys( $paths );
		}
		$summary = self::format_change_counts( $new_counts );
		if ( '' !== $summary ) {
			Olisec_Activity_Log::log(
				'scan_changes',
				sprintf(
					/* translators: %s: comma-separated counts, with a singular or plural phrase for each count that is not zero. */
					__( 'New file changes detected: %s', 'oli-security' ),
					$summary
				),
				array(
					'user'    => 0,
					'ip'      => '',
					'context' => $context,
				)
			);
		}
		if ( $new_counts['uploads'] > 0 ) {
			Olisec_Activity_Log::log(
				'scan_uploads_executable',
				/* translators: %d: number of files. */
				sprintf( _n( '%d executable file found in the uploads directory.', '%d executable files found in the uploads directory.', $new_counts['uploads'], 'oli-security' ), $new_counts['uploads'] ),
				array(
					'user' => 0,
					'ip'   => '',
				)
			);
		}
	}

	/**
	 * Emails the addresses from alert_recipients() when a wiped baseline is rebuilt.
	 *
	 * @param array<string, mixed> $state Scan state.
	 * @return void
	 */
	private static function send_baseline_recreated( array $state ) {
		$to = self::alert_recipients();
		if ( ! $to ) {
			return;
		}

		$count = isset( $state['recreated_executable_count'] ) ? (int) $state['recreated_executable_count'] : 0;
		$paths = isset( $state['recreated_executables'] ) ? (array) $state['recreated_executables'] : array();
		$lines = array(
			sprintf(
				/* translators: %s: site URL. */
				__( 'The file baseline on %s was empty even though one had already been created. It was rebuilt from the files on disk.', 'oli-security' ),
				home_url( '/' )
			),
			'',
		);
		if ( $count > 0 ) {
			$lines[] = __( 'Review the files below in the dashboard. They stay listed until you accept them. They were not added to the new baseline.', 'oli-security' );
			$lines[] = '';
			$lines[] = sprintf(
				/* translators: %d: number of files. */
				_n( '%d executable file in uploads was left open:', '%d executable files in uploads were left open:', $count, 'oli-security' ),
				$count
			);
			foreach ( $paths as $path ) {
				$lines[] = '  ' . $path;
			}
			if ( $count > count( $paths ) ) {
				/* translators: %d: number of additional files. */
				$lines[] = '  ' . sprintf( __( '...and %d more.', 'oli-security' ), $count - count( $paths ) );
			}
			$lines[] = '';
			$lines[] = __( 'Empty index.php files, index.php files that contain only the <?php tag, comments and whitespace, and .htaccess files that only deny access, are not listed.', 'oli-security' );
			$lines[] = '';
			$lines[] = __( 'Open the File changes screen to review them:', 'oli-security' );
			$lines[] = admin_url( 'options-general.php?page=oli-security&tab=files' );
		} else {
			$lines[] = __( 'No executable file in uploads was left open.', 'oli-security' );
			$lines[] = '';
			$lines[] = __( 'Empty index.php files, index.php files that contain only the <?php tag, comments and whitespace, and .htaccess files that only deny access, are not listed.', 'oli-security' );
		}

		$subject = sprintf(
			/* translators: %s: site name. */
			__( '[%s] Baseline recreated', 'oli-security' ),
			wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES )
		);
		wp_mail( $to, $subject, implode( "\n", $lines ) );
	}

	/**
	 * Emails new findings: totals per type, then up to EMAIL_LIMIT paths per type with
	 * executable files first.
	 *
	 * @param array                               $summary   Summary.
	 * @param array<string, array<string, mixed>> $new_items Type => [ path => executable ].
	 * @return bool
	 */
	public static function send_alert( array $summary, array $new_items ) {
		$counts = $summary['counts'];
		$new    = $summary['new'];
		$lines  = array();

		$lines[] = sprintf(
			/* translators: %s: site URL. */
			__( 'Unexpected file changes were detected on %s.', 'oli-security' ),
			home_url( '/' )
		);
		$lines[] = '';
		$lines[] = 'incomplete' === $summary['status']
			? __( 'Scan status: INCOMPLETE, needs review.', 'oli-security' )
			: __( 'Scan status: needs review.', 'oli-security' );
		foreach ( self::incomplete_reasons( $summary ) as $reason ) {
			$lines[] = '  ' . $reason;
		}
		if ( $new['uploads'] > 0 ) {
			$lines[] = '';
			/* translators: %d: number of files. */
			$lines[] = sprintf( _n( 'WARNING: %d executable file was found in the uploads directory. Uploads should only contain media; a script there is a common sign of compromise.', 'WARNING: %d executable files were found in the uploads directory. Uploads should only contain media; a script there is a common sign of compromise.', $new['uploads'], 'oli-security' ), $new['uploads'] );
		}

		$lines[] = '';
		$lines[] = __( 'Totals (new since the last alert / all waiting for review):', 'oli-security' );
		foreach ( self::type_labels() as $type => $label ) {
			if ( $counts[ $type ] > 0 ) {
				$lines[] = sprintf( '  %1$s: %2$d / %3$d', $label, $new[ $type ], $counts[ $type ] );
			}
		}
		/* translators: 1: new executable files, 2: all executable files. */
		$lines[] = '  ' . sprintf( __( 'Executable files (PHP and other scripts): %1$d / %2$d', 'oli-security' ), $new['executable'], $counts['executable'] );

		foreach ( self::type_labels() as $type => $label ) {
			if ( empty( $new_items[ $type ] ) ) {
				continue;
			}
			$lines[] = '';
			/* translators: %s: change type label. */
			$lines[] = sprintf( __( '%s (new, executable files first):', 'oli-security' ), $label );
			foreach ( $new_items[ $type ] as $path => $executable ) {
				$lines[] = '  ' . ( $executable ? '[!] ' : '' ) . $path;
			}
			if ( $new[ $type ] > count( $new_items[ $type ] ) ) {
				/* translators: %d: number of additional files. */
				$lines[] = '  ' . sprintf( __( '...and %d more, listed in the dashboard.', 'oli-security' ), $new[ $type ] - count( $new_items[ $type ] ) );
			}
		}

		$lines[] = '';
		$lines[] = __( '[!] = executable file.', 'oli-security' );
		$lines[] = __( 'Nothing has been accepted automatically: these files stay listed, and are compared with the last approved version, until you review and accept them in the dashboard. The full list can be exported as CSV.', 'oli-security' );
		$lines[] = admin_url( 'options-general.php?page=oli-security&tab=files' );

		$subject = $new['uploads'] > 0
			/* translators: %s: site name. */
			? __( '[%s] Executable files found in uploads', 'oli-security' )
			/* translators: %s: site name. */
			: __( '[%s] File changes detected', 'oli-security' );
		$subject = sprintf( $subject, wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) );

		/**
		 * Filters the file change alert email.
		 *
		 * @param array $email     { to, subject, message }.
		 * @param array $summary   Summary.
		 * @param array $new_items New findings listed, by type.
		 */
		$email = apply_filters(
			'olisec_scan_alert_email',
			array(
				'to'      => self::recipients(),
				'subject' => $subject,
				'message' => implode( "\n", $lines ),
			),
			$summary,
			$new_items
		);

		if ( empty( $email['to'] ) ) {
			return false;
		}
		return wp_mail( $email['to'], $email['subject'], $email['message'] );
	}

	/**
	 * Forgets update snapshots and rebaselined paths of the current request.
	 *
	 * @return void
	 */
	public static function reset_request_cache() {
		self::$snapshots       = array();
		self::$rebaselined     = array();
		self::$area_dirs       = null;
		self::$exclude_regexes = null;
		self::$last_package    = '';
		self::$offsite_updates = array();
		self::$installed_slugs = null;
	}

	/**
	 * Deletes the baseline rows and findings. The initialized flag is kept, so the next
	 * scan rebuilds the baseline, emails non-trivial executable files in uploads, and
	 * leaves them open until an administrator accepts them.
	 *
	 * @return void
	 */
	public static function reset_baseline() {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', self::baseline_table() ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', self::findings_table() ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
		delete_option( self::STATE );
		delete_option( self::LOCK );
		self::reset_request_cache();
	}
}
