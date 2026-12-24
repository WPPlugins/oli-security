<?php
/**
 * Strips privacy-sensitive metadata from uploaded media.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Removes EXIF/IPTC/XMP/GPS from images and Office core/app properties.
 *
 * Writes are atomic (temp file, verify, rename). Batch stripping keeps a backup in a
 * sentinel-marked plugin subfolder in the protected plugin folder under uploads
 * (wp_upload_dir()/oli-security/). Upload-time stripping does not keep a backup.
 * Failures are logged and never block an upload. PDF stripping is deferred.
 */
class Olisec_Metadata {

	/**
	 * Option storing the resumable batch cursor.
	 */
	const BATCH_OPTION = 'olisec_meta_batch';

	/**
	 * Option storing the active plugin-owned backup subfolder (absolute).
	 */
	const BACKUP_PATH_OPTION = 'olisec_meta_backup_path';

	/**
	 * Option storing the random token used in the plugin-owned subfolder name.
	 */
	const BACKUP_TOKEN_OPTION = 'olisec_meta_backup_token';

	/**
	 * Option storing previously used backup subfolders (purge/uninstall after relocation).
	 */
	const BACKUP_HISTORY_OPTION = 'olisec_meta_backup_history';

	/**
	 * Sentinel basename written only inside plugin-owned backup subfolders.
	 */
	const BACKUP_SENTINEL = '.olisec-meta-backup';

	/**
	 * Attachment post meta: map of uploads-relative path => backup basename + created.
	 */
	const BACKUP_META = '_olisec_meta_backups';

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function init() {
		add_filter( 'wp_handle_upload', array( __CLASS__, 'on_upload' ), 20 );
		add_filter( 'wp_generate_attachment_metadata', array( __CLASS__, 'on_generate_metadata' ), 20, 2 );
		add_action( 'olisec_daily_cleanup', array( __CLASS__, 'purge_expired_backups' ) );
	}

	/**
	 * MIME types handled when the matching toggle is on.
	 *
	 * @return array<string, string> mime => group (image|office).
	 */
	public static function mime_map() {
		$map = array(
			'image/jpeg' => 'image',
			'image/jpg'  => 'image',
			'image/png'  => 'image',
			'image/webp' => 'image',
			'image/tiff' => 'image',
			'application/vnd.openxmlformats-officedocument.wordprocessingml.document' => 'office',
			'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' => 'office',
			'application/vnd.openxmlformats-officedocument.presentationml.presentation' => 'office',
		);

		/**
		 * Filters the MIME → group map used for metadata stripping.
		 *
		 * @param array<string, string> $map MIME type => image|office.
		 */
		return (array) apply_filters( 'olisec_strip_metadata_mimes', $map );
	}

	/**
	 * Whether a MIME type should be stripped given current settings.
	 *
	 * @param string $mime MIME type.
	 * @return string|false Group name, or false when skipped.
	 */
	public static function group_for_mime( $mime ) {
		$mime = strtolower( trim( (string) $mime ) );
		$map  = self::mime_map();
		if ( ! isset( $map[ $mime ] ) ) {
			return false;
		}
		foreach ( (array) Olisec_Settings::get( 'meta_strip_mime_excludes' ) as $excluded ) {
			if ( strtolower( trim( (string) $excluded ) ) === $mime ) {
				return false;
			}
		}
		$group = $map[ $mime ];
		if ( 'image' === $group && ! Olisec_Settings::get( 'meta_strip_images' ) ) {
			return false;
		}
		if ( 'office' === $group && ! Olisec_Settings::get( 'meta_strip_office' ) ) {
			return false;
		}
		if ( 'pdf' === $group ) {
			return false;
		}
		return $group;
	}

	/**
	 * Absolute uploads basedir (realpath when possible).
	 *
	 * @return string
	 */
	public static function uploads_basedir() {
		$uploads = wp_upload_dir( null, false );
		$dir     = isset( $uploads['basedir'] ) ? (string) $uploads['basedir'] : '';
		$real    = $dir ? realpath( $dir ) : false;
		return $real ? $real : untrailingslashit( $dir );
	}

	/**
	 * Whether a path resolves to a regular file inside the uploads directory (no symlink escape).
	 *
	 * @param string $path Absolute path.
	 * @return string|false Real path when allowed, false otherwise.
	 */
	public static function assert_uploads_file( $path ) {
		if ( ! is_string( $path ) || '' === $path ) {
			return false;
		}
		$base = self::uploads_basedir();
		if ( '' === $base ) {
			return false;
		}
		if ( is_link( $path ) ) {
			return false;
		}
		$real = realpath( $path );
		if ( false === $real || ! is_file( $real ) || is_link( $real ) ) {
			return false;
		}
		$base = trailingslashit( str_replace( '\\', '/', $base ) );
		$file = str_replace( '\\', '/', $real );
		if ( 0 !== strpos( $file, $base ) ) {
			return false;
		}
		return $real;
	}

	/**
	 * Whether path comparisons should ignore case (Windows / macOS).
	 *
	 * @return bool
	 */
	public static function path_compare_insensitive() {
		if ( defined( 'PHP_OS_FAMILY' ) ) {
			return in_array( PHP_OS_FAMILY, array( 'Windows', 'Darwin' ), true );
		}
		return ( false !== stripos( PHP_OS, 'WIN' ) ) || ( false !== stripos( PHP_OS, 'Darwin' ) );
	}

	/**
	 * Resolves a path for comparison: refuses "..", uses realpath of the nearest existing ancestor.
	 *
	 * @param string $dir Absolute or relative directory.
	 * @return string|false Normalized absolute path with forward slashes, or false when unsafe/unresolvable.
	 */
	public static function resolve_path( $dir ) {
		$dir = str_replace( '\\', '/', (string) $dir );
		if ( '' === $dir || preg_match( '#(?:^|/)\.\.(?:/|$)#', $dir ) ) {
			return false;
		}
		$dir      = untrailingslashit( $dir );
		$suffix   = array();
		$probe    = $dir;
		$resolved = false;
		while ( $probe && '.' !== $probe ) {
			$resolved = realpath( $probe );
			if ( false !== $resolved ) {
				break;
			}
			$base = basename( $probe );
			if ( '' === $base || '.' === $base || '..' === $base ) {
				return false;
			}
			$suffix[] = $base;
			$parent   = dirname( $probe );
			if ( $parent === $probe ) {
				return false;
			}
			$probe = $parent;
		}
		if ( false === $resolved ) {
			return false;
		}
		$full = str_replace( '\\', '/', untrailingslashit( $resolved ) );
		foreach ( array_reverse( $suffix ) as $part ) {
			if ( '..' === $part || '.' === $part || '' === $part ) {
				return false;
			}
			$full .= '/' . $part;
		}
		return $full;
	}

	/**
	 * Whether a directory is under the WordPress core directory or the uploads tree (likely web-served).
	 *
	 * Resolves with realpath (nearest existing ancestor). Paths containing ".." are treated as
	 * web-accessible (refused for backups). Comparisons are case-insensitive on Windows and macOS.
	 *
	 * @param string $dir Absolute directory.
	 * @return bool
	 */
	public static function path_is_web_accessible( $dir ) {
		$resolved = self::resolve_path( $dir );
		if ( false === $resolved || '' === $resolved ) {
			return true;
		}
		$roots = array();
		$abs   = realpath( Olisec_Paths::root() );
		if ( $abs ) {
			$roots[] = untrailingslashit( str_replace( '\\', '/', $abs ) );
		}
		$uploads = self::uploads_basedir();
		if ( $uploads ) {
			$up      = realpath( $uploads );
			$roots[] = untrailingslashit( str_replace( '\\', '/', $up ? $up : $uploads ) );
		}
		$insensitive = self::path_compare_insensitive();
		$haystack    = $insensitive ? strtolower( $resolved ) : $resolved;
		foreach ( $roots as $root ) {
			if ( '' === $root ) {
				continue;
			}
			$needle = $insensitive ? strtolower( $root ) : $root;
			if ( $haystack === $needle || 0 === strpos( $haystack . '/', $needle . '/' ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether the active backup directory is under the core directory or uploads (uploads fallback).
	 * Does not create directories.
	 *
	 * @return bool
	 */
	public static function backup_dir_is_web_accessible() {
		$dir = self::backup_dir( false );
		if ( is_wp_error( $dir ) || ! $dir || ! is_dir( $dir ) ) {
			return false;
		}
		return self::path_is_web_accessible( $dir );
	}

	/**
	 * Whether a directory basename matches the plugin-owned backup folder pattern.
	 *
	 * @param string $dir Absolute directory.
	 * @return bool
	 */
	public static function is_backup_dirname( $dir ) {
		return (bool) preg_match( '/^oli-security-meta-backups-[a-f0-9]{32}$/', basename( untrailingslashit( (string) $dir ) ) );
	}

	/**
	 * Whether a directory is a plugin-owned backup folder (strict name + sentinel).
	 *
	 * @param string $dir Absolute directory.
	 * @return bool
	 */
	public static function is_plugin_backup_dir( $dir ) {
		$dir = untrailingslashit( (string) $dir );
		if ( '' === $dir || ! is_dir( $dir ) || ! self::is_backup_dirname( $dir ) ) {
			return false;
		}
		$sentinel = trailingslashit( $dir ) . self::BACKUP_SENTINEL;
		if ( ! is_file( $sentinel ) ) {
			return false;
		}
		$contents = (string) file_get_contents( $sentinel ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		return 0 === strpos( $contents, 'oli-security-meta-backup' );
	}

	/**
	 * Whether a basename matches the plugin's unguessable backup filename pattern.
	 *
	 * @param string $name Basename.
	 * @return bool
	 */
	public static function is_backup_filename( $name ) {
		return (bool) preg_match( '/^[a-f0-9]{32}(?:\.[a-z0-9]{1,10})?$/', (string) $name );
	}

	/**
	 * Random hex token.
	 *
	 * @param int $bytes Entropy bytes.
	 * @return string
	 */
	public static function random_token( $bytes = 16 ) {
		try {
			return bin2hex( random_bytes( $bytes ) );
		} catch ( Exception $e ) {
			return strtolower( wp_generate_password( $bytes * 2, false, false ) );
		}
	}

	/**
	 * Appends a directory to the backup history without changing the active path.
	 *
	 * @param string $dir Absolute directory.
	 * @return void
	 */
	public static function history_backup_dir( $dir ) {
		$dir = untrailingslashit( (string) $dir );
		if ( '' === $dir ) {
			return;
		}
		$history = get_option( self::BACKUP_HISTORY_OPTION, array() );
		$history = is_array( $history ) ? $history : array();
		if ( ! in_array( $dir, $history, true ) ) {
			$history[] = $dir;
			update_option( self::BACKUP_HISTORY_OPTION, array_values( $history ), false );
		}
	}

	/**
	 * Remembers a plugin-owned backup directory as active and in history.
	 *
	 * @param string $dir Absolute directory.
	 * @return void
	 */
	public static function remember_backup_dir( $dir ) {
		$dir = untrailingslashit( (string) $dir );
		if ( '' === $dir ) {
			return;
		}
		$previous = get_option( self::BACKUP_PATH_OPTION, '' );
		if ( is_string( $previous ) && '' !== $previous && $previous !== $dir ) {
			self::history_backup_dir( $previous );
		}
		update_option( self::BACKUP_PATH_OPTION, $dir, false );
		self::history_backup_dir( $dir );
	}

	/**
	 * All known plugin backup directories (current + history + legacy), without creating.
	 *
	 * @return string[]
	 */
	public static function known_backup_dirs() {
		$dirs   = array();
		$stored = get_option( self::BACKUP_PATH_OPTION, '' );
		if ( is_string( $stored ) && '' !== $stored ) {
			$dirs[] = untrailingslashit( $stored );
		}
		$history = get_option( self::BACKUP_HISTORY_OPTION, array() );
		if ( is_array( $history ) ) {
			foreach ( $history as $h ) {
				if ( is_string( $h ) && '' !== $h ) {
					$dirs[] = untrailingslashit( $h );
				}
			}
		}
		$token = get_option( self::BACKUP_TOKEN_OPTION, '' );
		$base  = self::uploads_basedir();
		$own   = Olisec_Storage::dir( false );
		if ( '' !== $own && is_string( $token ) && '' !== $token ) {
			$dirs[] = $own . 'oli-security-meta-backups-' . $token;
		}
		if ( $base && is_string( $token ) && '' !== $token ) {
			$dirs[] = trailingslashit( $base ) . 'oli-security-meta-backups-' . $token;
			$dirs[] = trailingslashit( $base ) . 'olisec-mb-' . $token;
		}
		if ( $base ) {
			$dirs[] = trailingslashit( $base ) . 'oli-security-meta-backups';
		}
		return array_values( array_unique( $dirs ) );
	}

	/**
	 * Builds the intended plugin subfolder path under a parent (no mkdir).
	 *
	 * @param string $parent Parent directory.
	 * @return string|WP_Error
	 */
	public static function subfolder_under_parent( $parent_dir ) {
		$parent_dir = untrailingslashit( (string) $parent_dir );
		if ( '' === $parent_dir ) {
			return new WP_Error( 'olisec_meta_backup_dir', __( 'Could not create the metadata backup directory.', 'oli-security' ) );
		}
		$token = get_option( self::BACKUP_TOKEN_OPTION, '' );
		if ( ! is_string( $token ) || strlen( $token ) < 16 ) {
			$token = self::random_token( 16 );
			update_option( self::BACKUP_TOKEN_OPTION, $token, false );
		}
		return trailingslashit( $parent_dir ) . 'oli-security-meta-backups-' . $token;
	}

	/**
	 * Creates and hardens a plugin-owned backup subfolder (sentinel + blockers).
	 *
	 * @param string $dir            Absolute subfolder path.
	 * @param bool   $allow_web_root When true, allow uploads-based fallback.
	 * @return string|WP_Error Real path on success.
	 */
	public static function ensure_backup_dir( $dir, $allow_web_root = false ) {
		$dir = untrailingslashit( (string) $dir );
		if ( '' === $dir || ! self::is_backup_dirname( $dir ) ) {
			return new WP_Error( 'olisec_meta_backup_dir', __( 'Could not create the metadata backup directory.', 'oli-security' ) );
		}
		if ( false === self::resolve_path( $dir ) ) {
			return new WP_Error(
				'olisec_meta_backup_webroot',
				__( 'Refusing a metadata backup directory inside the web root (WordPress directory or uploads).', 'oli-security' )
			);
		}
		if ( ! $allow_web_root && self::path_is_web_accessible( $dir ) ) {
			return new WP_Error(
				'olisec_meta_backup_webroot',
				__( 'Refusing a metadata backup directory inside the web root (WordPress directory or uploads).', 'oli-security' )
			);
		}
		if ( ! is_dir( $dir ) && ! wp_mkdir_p( $dir ) ) {
			return new WP_Error( 'olisec_meta_backup_dir', __( 'Could not create the metadata backup directory.', 'oli-security' ) );
		}
		// Re-check after mkdir: symlink race or case-insensitive FS could land under webroot.
		if ( ! $allow_web_root && self::path_is_web_accessible( $dir ) ) {
			return new WP_Error(
				'olisec_meta_backup_webroot',
				__( 'Refusing a metadata backup directory inside the web root (WordPress directory or uploads).', 'oli-security' )
			);
		}
		if ( ! is_writable( $dir ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- Local backup directory probe.
			return new WP_Error( 'olisec_meta_backup_dir', __( 'The metadata backup directory is not writable.', 'oli-security' ) );
		}
		self::write_sentinel( $dir );
		self::harden_backup_dir( $dir );
		$real = realpath( $dir );
		$real = $real ? $real : $dir;
		self::remember_backup_dir( $real );
		return $real;
	}

	/**
	 * Writes the sentinel file that marks a plugin-owned backup folder.
	 *
	 * @param string $dir Directory.
	 * @return void
	 */
	public static function write_sentinel( $dir ) {
		$sentinel = trailingslashit( $dir ) . self::BACKUP_SENTINEL;
		if ( ! file_exists( $sentinel ) ) {
			file_put_contents( $sentinel, "oli-security-meta-backup\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		}
	}

	/**
	 * Resolves the active plugin-owned backup subfolder:
	 * `wp_upload_dir()/oli-security/oli-security-meta-backups-<token>`, inside the protected plugin folder.
	 *
	 * A folder recorded by an older version elsewhere stays in history, so restore and purge still find it.
	 * Creates directories only when $create is true (actual batch backup write).
	 *
	 * @param bool $create Create and harden when missing.
	 * @return string|WP_Error Absolute path (the path it will have when not created yet and $create is false), or an error.
	 */
	public static function backup_dir( $create = true ) {
		$root = Olisec_Storage::dir( $create );
		if ( '' === $root && ! $create ) {
			// Nothing is written: report where the folder will be once a backup needs it. A path that
			// exists but is refused (a symlink, a file) stays an error.
			$planned = Olisec_Storage::planned_dir();
			if ( '' !== $planned && ! file_exists( untrailingslashit( $planned ) ) && ! is_link( untrailingslashit( $planned ) ) ) {
				$root = $planned;
			}
		}
		if ( '' === $root ) {
			return new WP_Error( 'olisec_meta_uploads', __( 'Uploads directory is not available.', 'oli-security' ) );
		}
		$sub = self::subfolder_under_parent( untrailingslashit( $root ) );
		if ( is_wp_error( $sub ) ) {
			return $sub;
		}
		$stored = get_option( self::BACKUP_PATH_OPTION, '' );
		if ( is_string( $stored ) && '' !== $stored && untrailingslashit( $stored ) !== untrailingslashit( $sub ) ) {
			// Older versions could store backups outside uploads. They stay in history for restore and purge.
			self::history_backup_dir( $stored );
		}
		if ( ! $create ) {
			if ( is_dir( $sub ) ) {
				$real = realpath( $sub );
				return $real ? $real : $sub;
			}
			return $sub;
		}
		return self::ensure_backup_dir( $sub, true );
	}

	/**
	 * Drops web-access blockers into the plugin-owned backup directory only.
	 *
	 * @param string $dir Directory.
	 * @return void
	 */
	public static function harden_backup_dir( $dir ) {
		if ( ! is_dir( $dir ) ) {
			return;
		}
		$htaccess = trailingslashit( $dir ) . '.htaccess';
		if ( ! file_exists( $htaccess ) ) {
			file_put_contents( $htaccess, "Require all denied\nDeny from all\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		}
		$index = trailingslashit( $dir ) . 'index.php';
		if ( ! file_exists( $index ) ) {
			file_put_contents( $index, "<?php\n// Silence is golden.\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		}
		$web = trailingslashit( $dir ) . 'web.config';
		if ( ! file_exists( $web ) ) {
			file_put_contents( // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
				$web,
				"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<configuration><system.webServer><authorization><deny users=\"*\" /></authorization></system.webServer></configuration>\n"
			);
		}
	}

	/**
	 * Upload filter: strip metadata when applicable. Never blocks the upload.
	 *
	 * @param array<string, string> $file Upload data (file, url, type).
	 * @return array<string, string>
	 */
	public static function on_upload( $file ) {
		if ( ! is_array( $file ) || empty( $file['file'] ) || empty( $file['type'] ) ) {
			return $file;
		}
		$group = self::group_for_mime( $file['type'] );
		if ( ! $group ) {
			return $file;
		}
		// Upload-time stripping: no durable backup (original just arrived; keep site private).
		$result = self::strip_file( $file['file'], $group, false, 0, false );
		if ( is_wp_error( $result ) ) {
			self::log_failure( $file['file'], $result, $file['type'], $group, 0 );
		}
		return $file;
	}

	/**
	 * After WordPress builds sizes / -scaled originals, strip each file still inside uploads.
	 * No durable backup during upload generation (same as on_upload).
	 *
	 * @param array<string, mixed> $metadata      Attachment metadata.
	 * @param int                  $attachment_id Attachment ID.
	 * @return array<string, mixed>
	 */
	public static function on_generate_metadata( $metadata, $attachment_id ) {
		$attachment_id = (int) $attachment_id;
		$mime          = get_post_mime_type( $attachment_id );
		$group         = self::group_for_mime( (string) $mime );
		if ( ! $group || ! is_array( $metadata ) ) {
			return $metadata;
		}
		foreach ( self::attachment_paths( $attachment_id, $metadata ) as $path ) {
			$result = self::strip_file( $path, $group, false, $attachment_id, false );
			if ( is_wp_error( $result ) ) {
				self::log_failure( $path, $result, (string) $mime, $group, $attachment_id );
			}
		}
		return $metadata;
	}

	/**
	 * Absolute paths for an attachment: main file, original_image, and every size.
	 *
	 * @param int                       $attachment_id Attachment ID.
	 * @param array<string, mixed>|null $metadata      Optional metadata.
	 * @return string[]
	 */
	public static function attachment_paths( $attachment_id, $metadata = null ) {
		$paths = array();
		$main  = get_attached_file( $attachment_id );
		if ( is_string( $main ) && '' !== $main ) {
			$paths[] = $main;
		}
		if ( function_exists( 'wp_get_original_image_path' ) ) {
			$original = wp_get_original_image_path( $attachment_id );
			if ( is_string( $original ) && '' !== $original ) {
				$paths[] = $original;
			}
		}
		if ( null === $metadata ) {
			$metadata = wp_get_attachment_metadata( $attachment_id );
		}
		if ( is_array( $metadata ) ) {
			$dir = is_string( $main ) ? trailingslashit( dirname( $main ) ) : '';
			if ( ! empty( $metadata['file'] ) && is_string( $metadata['file'] ) ) {
				$uploads = wp_upload_dir( null, false );
				$basedir = isset( $uploads['basedir'] ) ? trailingslashit( (string) $uploads['basedir'] ) : '';
				if ( $basedir ) {
					$paths[] = $basedir . ltrim( $metadata['file'], '/\\' );
				}
			}
			if ( ! empty( $metadata['original_image'] ) && is_string( $metadata['original_image'] ) && $dir ) {
				$paths[] = $dir . basename( $metadata['original_image'] );
			}
			if ( ! empty( $metadata['sizes'] ) && is_array( $metadata['sizes'] ) && $dir ) {
				foreach ( $metadata['sizes'] as $size ) {
					if ( ! empty( $size['file'] ) && is_string( $size['file'] ) ) {
						$paths[] = $dir . basename( $size['file'] );
					}
				}
			}
		}
		$unique = array();
		foreach ( $paths as $path ) {
			$real = self::assert_uploads_file( $path );
			if ( $real ) {
				$unique[ $real ] = $real;
			}
		}
		return array_values( $unique );
	}

	/**
	 * Strips metadata from a file on disk.
	 *
	 * @param string $path          Absolute path.
	 * @param string $group         image|office.
	 * @param bool   $dry_run       When true, only report whether work would be done.
	 * @param int    $attachment_id Optional attachment for backup bookkeeping.
	 * @param bool   $make_backup   Durable backup (batch tool only; never on upload).
	 * @return true|WP_Error|array{changed?:bool,would_strip?:bool,skipped?:bool}
	 */
	public static function strip_file( $path, $group, $dry_run = false, $attachment_id = 0, $make_backup = false ) {
		$real = self::assert_uploads_file( $path );
		if ( ! $real ) {
			return new WP_Error( 'olisec_meta_path', __( 'File is outside the uploads directory or is a symlink.', 'oli-security' ) );
		}
		if ( ! is_readable( $real ) ) {
			return new WP_Error( 'olisec_meta_unreadable', __( 'File is not readable.', 'oli-security' ) );
		}

		if ( $dry_run ) {
			$probe = self::prepare_clean_bytes( $real, $group );
			if ( is_wp_error( $probe ) ) {
				return $probe;
			}
			return array(
				'would_strip' => ! empty( $probe['changed'] ),
				'changed'     => ! empty( $probe['changed'] ),
			);
		}

		$prepared = self::prepare_clean_bytes( $real, $group );
		if ( is_wp_error( $prepared ) ) {
			return $prepared;
		}
		if ( empty( $prepared['changed'] ) || empty( $prepared['bytes'] ) ) {
			return array(
				'changed' => false,
				'skipped' => true,
			);
		}

		$backup   = null;
		$previous = null;
		if ( $make_backup ) {
			$backup = self::backup_original( $real, (int) $attachment_id );
			if ( is_wp_error( $backup ) ) {
				return $backup;
			}
		} else {
			$previous = (string) file_get_contents( $real ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- In-memory rollback for upload path.
		}

		$written = self::atomic_replace( $real, $prepared['bytes'] );
		if ( is_wp_error( $written ) ) {
			// Propagate; atomic_replace never unlinks the original and keeps temp/sidecar on failure.
			return $written;
		}

		$verify = self::assert_uploads_file( $real );
		if ( ! $verify || ! is_readable( $verify ) || 0 === (int) filesize( $verify ) ) {
			if ( $backup && is_string( $backup ) && is_readable( $backup ) ) {
				$restored = self::atomic_replace( $real, (string) file_get_contents( $backup ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
				if ( is_wp_error( $restored ) ) {
					return $restored;
				}
			} elseif ( is_string( $previous ) && '' !== $previous ) {
				$restored = self::atomic_replace( $real, $previous );
				if ( is_wp_error( $restored ) ) {
					return $restored;
				}
			}
			return new WP_Error( 'olisec_meta_verify', __( 'Cleaned file failed verification; the previous bytes were restored when possible.', 'oli-security' ) );
		}

		return array( 'changed' => true );
	}

	/**
	 * Builds cleaned file bytes without writing.
	 *
	 * @param string $path  Real path.
	 * @param string $group image|office.
	 * @return array{bytes?:string,changed:bool}|WP_Error
	 */
	public static function prepare_clean_bytes( $path, $group ) {
		switch ( $group ) {
			case 'image':
				return self::prepare_clean_image( $path );
			case 'office':
				return self::prepare_clean_office( $path );
			default:
				return new WP_Error( 'olisec_meta_unknown', __( 'Unknown metadata group.', 'oli-security' ) );
		}
	}

	/**
	 * Image cleaning: Imagick (ICC + orientation preserved) or lossless JPEG segment strip.
	 * GD re-encode is never used.
	 *
	 * @param string $path Real path.
	 * @return array{bytes?:string,changed:bool}|WP_Error
	 */
	public static function prepare_clean_image( $path ) {
		$ext = strtolower( pathinfo( $path, PATHINFO_EXTENSION ) );
		if ( in_array( $ext, array( 'jpg', 'jpeg', 'jpe' ), true ) ) {
			$lossless = self::jpeg_strip_lossless( $path );
			if ( ! is_wp_error( $lossless ) ) {
				return $lossless;
			}
			// Fall through to Imagick when lossless parse fails.
		}

		if ( class_exists( 'Imagick', false ) ) {
			return self::imagick_strip( $path );
		}

		return new WP_Error(
			'olisec_meta_skip_gd',
			__( 'Skipped: lossless metadata stripping is unavailable for this image (Imagick missing and GD re-encode is not used).', 'oli-security' )
		);
	}

	/**
	 * Imagick strip preserving ICC and orientation, returning bytes for atomic write.
	 *
	 * @param string $path Path.
	 * @return array{bytes:string,changed:bool}|WP_Error
	 */
	public static function imagick_strip( $path ) {
		try {
			$before = (string) file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
			$img    = new Imagick( $path );
			$icc    = null;
			try {
				$profiles = $img->getImageProfiles( 'icc', true );
				if ( is_array( $profiles ) && isset( $profiles['icc'] ) ) {
					$icc = $profiles['icc'];
				}
			} catch ( Exception $e ) {
				unset( $e );
			}
			$orientation = null;
			try {
				$orientation = $img->getImageOrientation();
			} catch ( Exception $e ) {
				unset( $e );
			}
			$img->stripImage();
			if ( null !== $icc ) {
				$img->profileImage( 'icc', $icc );
			}
			if ( null !== $orientation && defined( 'Imagick::ORIENTATION_UNDEFINED' ) && Imagick::ORIENTATION_UNDEFINED !== $orientation ) {
				$img->setImageOrientation( $orientation );
			}
			$bytes = $img->getImagesBlob();
			$img->clear();
			$img->destroy();
			if ( ! is_string( $bytes ) || '' === $bytes ) {
				return new WP_Error( 'olisec_meta_imagick', __( 'Imagick produced an empty image.', 'oli-security' ) );
			}
			return array(
				'bytes'   => $bytes,
				'changed' => $bytes !== $before,
			);
		} catch ( Exception $e ) {
			return new WP_Error( 'olisec_meta_imagick', $e->getMessage() );
		}
	}

	/**
	 * Lossless JPEG: drop APP1 (EXIF/XMP), APP13, COM; keep APP2 ICC; keep orientation via a minimal EXIF when needed.
	 *
	 * @param string $path Path.
	 * @return array{bytes:string,changed:bool}|WP_Error
	 */
	public static function jpeg_strip_lossless( $path ) {
		$data = file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		if ( false === $data || strlen( $data ) < 4 || "\xFF\xD8" !== substr( $data, 0, 2 ) ) {
			return new WP_Error( 'olisec_meta_jpeg', __( 'Not a JPEG file.', 'oli-security' ) );
		}

		$orientation = self::jpeg_read_orientation( $data );
		$out         = "\xFF\xD8";
		$pos         = 2;
		$len         = strlen( $data );
		$changed     = false;

		while ( $pos < $len ) {
			if ( "\xFF" !== $data[ $pos ] ) {
				// Entropy-coded scan data: copy the remainder.
				$out .= substr( $data, $pos );
				break;
			}
			if ( $pos + 1 >= $len ) {
				break;
			}
			$marker = ord( $data[ $pos + 1 ] );
			// Standalone markers without length.
			if ( in_array( $marker, array( 0xD8, 0xD9 ), true ) || ( $marker >= 0xD0 && $marker <= 0xD7 ) ) {
				$out .= $data[ $pos ] . $data[ $pos + 1 ];
				$pos += 2;
				if ( 0xD9 === $marker ) {
					break;
				}
				continue;
			}
			if ( $pos + 3 >= $len ) {
				return new WP_Error( 'olisec_meta_jpeg', __( 'Truncated JPEG marker.', 'oli-security' ) );
			}
			$seglen = ( ord( $data[ $pos + 2 ] ) << 8 ) | ord( $data[ $pos + 3 ] );
			if ( $seglen < 2 || $pos + 2 + $seglen > $len ) {
				return new WP_Error( 'olisec_meta_jpeg', __( 'Invalid JPEG segment length.', 'oli-security' ) );
			}
			$segment = substr( $data, $pos, 2 + $seglen );
			$drop    = false;
			if ( 0xE1 === $marker ) {
				$drop    = true; // APP1 EXIF / XMP.
				$changed = true;
			} elseif ( 0xED === $marker ) {
				$drop    = true; // APP13 Photoshop / IPTC.
				$changed = true;
			} elseif ( 0xFE === $marker ) {
				$drop    = true; // COM.
				$changed = true;
			}
			// APP2 ICC_PROFILE and all other segments are kept as-is.
			if ( ! $drop ) {
				$out .= $segment;
			}
			$pos += 2 + $seglen;
			if ( 0xDA === $marker ) {
				// Start of scan: remainder is image data.
				$out .= substr( $data, $pos );
				break;
			}
		}

		if ( $orientation > 1 ) {
			$out     = self::jpeg_inject_orientation( $out, $orientation );
			$changed = true;
		}

		if ( ! $changed && $out === $data ) {
			return array(
				'bytes'   => $data,
				'changed' => false,
			);
		}

		if ( "\xFF\xD8" !== substr( $out, 0, 2 ) || strlen( $out ) < 4 ) {
			return new WP_Error( 'olisec_meta_jpeg', __( 'Lossless JPEG strip produced an invalid file.', 'oli-security' ) );
		}

		return array(
			'bytes'   => $out,
			'changed' => $out !== $data,
		);
	}

	/**
	 * Reads EXIF Orientation (1–8) from JPEG bytes, or 1 when absent.
	 *
	 * @param string $data JPEG bytes.
	 * @return int
	 */
	public static function jpeg_read_orientation( $data ) {
		$len = strlen( $data );
		$pos = 2;
		while ( $pos + 4 < $len && "\xFF" === $data[ $pos ] ) {
			$marker = ord( $data[ $pos + 1 ] );
			if ( $marker >= 0xD0 && $marker <= 0xD9 ) {
				$pos += 2;
				continue;
			}
			$seglen = ( ord( $data[ $pos + 2 ] ) << 8 ) | ord( $data[ $pos + 3 ] );
			if ( $seglen < 2 || $pos + 2 + $seglen > $len ) {
				break;
			}
			if ( 0xE1 === $marker ) {
				$payload = substr( $data, $pos + 4, $seglen - 2 );
				if ( 0 === strpos( $payload, "Exif\x00\x00" ) ) {
					$tiff = substr( $payload, 6 );
					$ori  = self::tiff_orientation( $tiff );
					if ( $ori >= 1 && $ori <= 8 ) {
						return $ori;
					}
				}
			}
			if ( 0xDA === $marker ) {
				break;
			}
			$pos += 2 + $seglen;
		}
		return 1;
	}

	/**
	 * Orientation tag from a TIFF header blob.
	 *
	 * @param string $tiff TIFF bytes.
	 * @return int
	 */
	private static function tiff_orientation( $tiff ) {
		if ( strlen( $tiff ) < 8 ) {
			return 1;
		}
		$endian = substr( $tiff, 0, 2 );
		if ( 'II' === $endian ) {
			$short = static function ( $bin ) {
				$u = unpack( 'v', $bin );
				return $u ? (int) $u[1] : 0;
			};
			$long  = static function ( $bin ) {
				$u = unpack( 'V', $bin );
				return $u ? (int) $u[1] : 0;
			};
		} elseif ( 'MM' === $endian ) {
			$short = static function ( $bin ) {
				$u = unpack( 'n', $bin );
				return $u ? (int) $u[1] : 0;
			};
			$long  = static function ( $bin ) {
				$u = unpack( 'N', $bin );
				return $u ? (int) $u[1] : 0;
			};
		} else {
			return 1;
		}
		$ifd = $long( substr( $tiff, 4, 4 ) );
		if ( $ifd + 2 > strlen( $tiff ) ) {
			return 1;
		}
		$count = $short( substr( $tiff, $ifd, 2 ) );
		for ( $i = 0; $i < $count; $i++ ) {
			$entry = $ifd + 2 + ( $i * 12 );
			if ( $entry + 12 > strlen( $tiff ) ) {
				break;
			}
			$tag = $short( substr( $tiff, $entry, 2 ) );
			if ( 0x0112 === $tag ) {
				return $short( substr( $tiff, $entry + 8, 2 ) );
			}
		}
		return 1;
	}

	/**
	 * Inserts a minimal EXIF APP1 with Orientation after SOI.
	 *
	 * @param string $jpeg        JPEG bytes (already without APP1).
	 * @param int    $orientation 1–8.
	 * @return string
	 */
	public static function jpeg_inject_orientation( $jpeg, $orientation ) {
		$orientation = max( 1, min( 8, (int) $orientation ) );
		// TIFF II, IFD0 with one Orientation tag (SHORT), value in offset field.
		$tiff    = 'II' . pack( 'v', 42 ) . pack( 'V', 8 );
		$tiff   .= pack( 'v', 1 );
		$tiff   .= pack( 'v', 0x0112 ) . pack( 'v', 3 ) . pack( 'V', 1 ) . pack( 'v', $orientation ) . pack( 'v', 0 );
		$tiff   .= pack( 'V', 0 );
		$payload = "Exif\x00\x00" . $tiff;
		$seglen  = strlen( $payload ) + 2;
		$app1    = "\xFF\xE1" . pack( 'n', $seglen ) . $payload;
		if ( "\xFF\xD8" !== substr( $jpeg, 0, 2 ) ) {
			return $jpeg;
		}
		return "\xFF\xD8" . $app1 . substr( $jpeg, 2 );
	}

	/**
	 * Office Open XML: cleaned package bytes.
	 *
	 * @param string $path Path.
	 * @return array{bytes:string,changed:bool}|WP_Error
	 */
	public static function prepare_clean_office( $path ) {
		if ( ! class_exists( 'ZipArchive', false ) ) {
			return new WP_Error( 'olisec_meta_zip', __( 'The ZipArchive extension is required to clean Office documents.', 'oli-security' ) );
		}
		$before = (string) file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		// The working copy goes to the server's temporary directory (wp_tempnam()), never next to
		// the upload, and it is deleted before this method returns.
		if ( ! function_exists( 'wp_tempnam' ) ) {
			require_once Olisec_Paths::admin_include( 'file.php' );
		}
		$tmp = wp_tempnam( 'olisec-office' );
		if ( ! is_string( $tmp ) || '' === $tmp || ! self::temp_path_is_private( $tmp ) ) {
			if ( is_string( $tmp ) && '' !== $tmp && is_file( $tmp ) ) {
				wp_delete_file( $tmp );
			}
			return new WP_Error( 'olisec_meta_tmp', __( 'Could not create a temporary Office copy.', 'oli-security' ) );
		}
		try {
			return self::clean_office_copy( $path, $tmp, $before );
		} finally {
			if ( is_file( $tmp ) ) {
				wp_delete_file( $tmp );
			}
		}
	}

	/**
	 * Whether a temporary file is outside the uploads tree and the WordPress directory.
	 *
	 * @param string $tmp Temporary file.
	 * @return bool
	 */
	private static function temp_path_is_private( $tmp ) {
		return ! self::path_is_web_accessible( dirname( $tmp ) );
	}

	/**
	 * Cleans the Office package in a private temporary copy.
	 *
	 * @param string $path   Original file.
	 * @param string $tmp    Private temporary file (deleted by the caller).
	 * @param string $before Original bytes.
	 * @return array{bytes:string,changed:bool}|WP_Error
	 */
	private static function clean_office_copy( $path, $tmp, $before ) {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_copy -- Private temporary copy from wp_tempnam(), deleted by the caller.
		if ( ! copy( $path, $tmp ) ) {
			return new WP_Error( 'olisec_meta_tmp', __( 'Could not create a temporary Office copy.', 'oli-security' ) );
		}
		$zip = new ZipArchive();
		if ( true !== $zip->open( $tmp ) ) {
			return new WP_Error( 'olisec_meta_zip_open', __( 'Could not open the Office document.', 'oli-security' ) );
		}
		$changed = false;
		foreach ( array( 'docProps/core.xml', 'docProps/app.xml' ) as $inner ) {
			$index = $zip->locateName( $inner );
			if ( false === $index ) {
				continue;
			}
			$xml = $zip->getFromIndex( $index );
			if ( ! is_string( $xml ) || '' === $xml ) {
				continue;
			}
			$clean = self::blank_office_xml( $xml );
			if ( $clean !== $xml ) {
				$zip->deleteName( $inner );
				$zip->addFromString( $inner, $clean );
				$changed = true;
			}
		}
		$zip->close();
		$bytes = (string) file_get_contents( $tmp ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		if ( '' === $bytes ) {
			return new WP_Error( 'olisec_meta_office', __( 'Office cleaning produced an empty file.', 'oli-security' ) );
		}
		return array(
			'bytes'   => $bytes,
			'changed' => $changed && $bytes !== $before,
		);
	}

	/**
	 * Replaces text content of common Dublin Core / app property elements with empty values.
	 *
	 * @param string $xml Source XML.
	 * @return string
	 */
	public static function blank_office_xml( $xml ) {
		$tags = array(
			'dc:title',
			'dc:subject',
			'dc:creator',
			'dc:description',
			'dc:language',
			'cp:lastModifiedBy',
			'cp:revision',
			'cp:category',
			'cp:contentStatus',
			'dcterms:created',
			'dcterms:modified',
			'Application',
			'Company',
			'Manager',
			'HyperlinkBase',
			'Template',
		);
		foreach ( $tags as $tag ) {
			$xml = preg_replace(
				'/(<' . preg_quote( $tag, '/' ) . '\b[^>]*>)([\s\S]*?)(<\/' . preg_quote( $tag, '/' ) . '>)/i',
				'$1$3',
				$xml
			);
		}
		return is_string( $xml ) ? $xml : '';
	}

	/**
	 * Optional rename callable for unit tests: `function ( string $from, string $to ): bool`.
	 * When null, PHP rename() is used. Never set in production.
	 *
	 * @var callable|null
	 */
	public static $rename_handler = null;

	/**
	 * Renames a file (or delegates to the test handler). Never unlinks.
	 *
	 * @param string $from Source path.
	 * @param string $to   Destination path.
	 * @return bool
	 */
	public static function try_rename( $from, $to ) {
		if ( is_callable( self::$rename_handler ) ) {
			return (bool) call_user_func( self::$rename_handler, $from, $to );
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename, WordPress.PHP.NoSilencedErrors.Discouraged -- Same-directory atomic replace for local uploads.
		return @rename( $from, $to );
	}

	/**
	 * Writes bytes via a same-directory temp file, verifies, then renames into place.
	 *
	 * Protocol when the destination file exists:
	 * 1. Write + verify the temporary file.
	 * 2. Rename the original to a `.bak` sidecar (never unlink the original).
	 * 3. Rename the temporary onto the original path.
	 * 4. On promotion failure: rename the sidecar back; keep the temporary.
	 * 5. If restore also fails: keep both the sidecar and the temporary; delete nothing.
	 * 6. On full success only: delete the sidecar (the temp path is already gone via rename).
	 *
	 * @param string $path  Destination real path.
	 * @param string $bytes File contents.
	 * @return true|WP_Error
	 */
	public static function atomic_replace( $path, $bytes ) {
		if ( ! is_string( $bytes ) || '' === $bytes ) {
			return new WP_Error( 'olisec_meta_empty', __( 'Refusing to write an empty file.', 'oli-security' ) );
		}
		$dir     = dirname( $path );
		$tmp     = trailingslashit( $dir ) . '.olisec-' . wp_generate_password( 12, false ) . '.tmp';
		$sidecar = trailingslashit( $dir ) . '.olisec-prev-' . wp_generate_password( 12, false ) . '.bak';
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Local media file under uploads.
		if ( false === file_put_contents( $tmp, $bytes, LOCK_EX ) ) {
			return new WP_Error( 'olisec_meta_write', __( 'Could not write the temporary cleaned file.', 'oli-security' ) );
		}
		clearstatcache( true, $tmp );
		if ( ! is_file( $tmp ) || filesize( $tmp ) !== strlen( $bytes ) ) {
			// Corrupt temp only — original untouched; safe to remove.
			wp_delete_file( $tmp );
			return new WP_Error( 'olisec_meta_verify', __( 'Temporary cleaned file failed size verification.', 'oli-security' ) );
		}

		$had_original = is_file( $path );
		if ( $had_original ) {
			if ( ! self::try_rename( $path, $sidecar ) ) {
				// Original still at $path; keep temp for inspection.
				return new WP_Error(
					'olisec_meta_rename',
					sprintf(
						/* translators: %s: temporary file path. */
						__( 'Could not replace the original with the cleaned file. The original file was kept. A cleaned temporary file remains at: %s.', 'oli-security' ),
						$tmp
					),
					array(
						'tmp'      => $tmp,
						'sidecar'  => '',
						'path'     => $path,
						'restored' => true,
					)
				);
			}
			if ( ! self::try_rename( $tmp, $path ) ) {
				$restored = self::try_rename( $sidecar, $path );
				// Keep the temporary always. Keep the sidecar if restore failed.
				if ( $restored ) {
					$message = sprintf(
						/* translators: %s: temporary file path. */
						__( 'Could not replace the original with the cleaned file. The original file was restored. A cleaned temporary file remains at: %s.', 'oli-security' ),
						$tmp
					);
				} else {
					$message = sprintf(
						/* translators: 1: sidecar .bak path, 2: temporary file path. */
						__( 'Could not replace the original with the cleaned file. The uploads path is empty: the original is in the hidden sidecar %1$s and the cleaned temporary file is at %2$s. Do not delete those files until the original is restored.', 'oli-security' ),
						$sidecar,
						$tmp
					);
				}
				return new WP_Error(
					'olisec_meta_rename',
					$message,
					array(
						'tmp'      => $tmp,
						'sidecar'  => $restored ? '' : $sidecar,
						'path'     => $path,
						'restored' => $restored,
					)
				);
			}
			// Full success: only the sidecar remains to clean up.
			if ( is_file( $sidecar ) ) {
				wp_delete_file( $sidecar );
			}
			return true;
		}

		// No original file: promote temp into place; keep temp if that fails.
		if ( ! self::try_rename( $tmp, $path ) ) {
			return new WP_Error(
				'olisec_meta_rename',
				__( 'Could not replace the original with the cleaned file.', 'oli-security' ),
				array(
					'tmp'      => $tmp,
					'sidecar'  => '',
					'path'     => $path,
					'restored' => false,
				)
			);
		}
		return true;
	}

	/**
	 * Copies the current file into the protected backup directory with a non-guessable name.
	 *
	 * @param string $path          Real path.
	 * @param int    $attachment_id Attachment ID (0 when unknown).
	 * @return string|WP_Error Backup path.
	 */
	public static function backup_original( $path, $attachment_id = 0 ) {
		$dir = self::backup_dir( true );
		if ( is_wp_error( $dir ) ) {
			return $dir;
		}
		$base  = self::uploads_basedir();
		$rel   = ltrim( str_replace( '\\', '/', substr( str_replace( '\\', '/', $path ), strlen( trailingslashit( str_replace( '\\', '/', $base ) ) ) ) ), '/' );
		$ext   = strtolower( pathinfo( $path, PATHINFO_EXTENSION ) );
		$ext   = preg_replace( '/[^a-z0-9]/', '', (string) $ext );
		$token = self::random_token( 16 );
		$name  = $token . ( $ext ? '.' . $ext : '' );
		$dest  = trailingslashit( $dir ) . $name;
		if ( ! copy( $path, $dest ) ) {
			return new WP_Error( 'olisec_meta_backup', __( 'Could not back up the original file before stripping.', 'oli-security' ) );
		}
		if ( $attachment_id > 0 ) {
			$map         = get_post_meta( $attachment_id, self::BACKUP_META, true );
			$map         = is_array( $map ) ? $map : array();
			$map[ $rel ] = array(
				'file'    => $name,
				'created' => time(),
			);
			update_post_meta( $attachment_id, self::BACKUP_META, $map );
		}
		return $dest;
	}

	/**
	 * Restores a backed-up original over the current uploads file.
	 *
	 * @param int    $attachment_id Attachment ID.
	 * @param string $relative      Relative path under uploads (empty = main file).
	 * @return true|WP_Error
	 */
	public static function restore_backup( $attachment_id, $relative = '' ) {
		$attachment_id = (int) $attachment_id;
		$map           = get_post_meta( $attachment_id, self::BACKUP_META, true );
		if ( ! is_array( $map ) || ! $map ) {
			return new WP_Error( 'olisec_meta_no_backup', __( 'No metadata backup is recorded for this attachment.', 'oli-security' ) );
		}
		if ( '' === $relative ) {
			$main     = get_attached_file( $attachment_id );
			$base     = self::uploads_basedir();
			$relative = is_string( $main ) ? ltrim( str_replace( '\\', '/', substr( str_replace( '\\', '/', $main ), strlen( trailingslashit( str_replace( '\\', '/', $base ) ) ) ) ), '/' ) : '';
		}
		if ( '' === $relative || empty( $map[ $relative ]['file'] ) ) {
			return new WP_Error( 'olisec_meta_no_backup', __( 'No backup matches that file.', 'oli-security' ) );
		}
		$backup_name = basename( (string) $map[ $relative ]['file'] );
		if ( ! self::is_backup_filename( $backup_name ) ) {
			return new WP_Error( 'olisec_meta_no_backup', __( 'No backup matches that file.', 'oli-security' ) );
		}
		$backup = '';
		foreach ( self::known_backup_dirs() as $dir ) {
			if ( ! self::is_plugin_backup_dir( $dir ) ) {
				continue;
			}
			$candidate = trailingslashit( $dir ) . $backup_name;
			if ( is_readable( $candidate ) ) {
				$backup = $candidate;
				break;
			}
		}
		if ( '' === $backup ) {
			return new WP_Error( 'olisec_meta_backup_missing', __( 'The backup file is missing.', 'oli-security' ) );
		}
		$base   = self::uploads_basedir();
		$target = trailingslashit( $base ) . ltrim( str_replace( '\\', '/', $relative ), '/' );
		$real   = self::assert_uploads_file( $target );
		if ( ! $real ) {
			// Target may be missing; require its parent directory to stay inside uploads.
			$parent = realpath( dirname( $target ) );
			$root   = trailingslashit( str_replace( '\\', '/', $base ) );
			if ( ! $parent || 0 !== strpos( str_replace( '\\', '/', $parent ) . '/', $root ) ) {
				return new WP_Error( 'olisec_meta_path', __( 'Restore target is outside uploads.', 'oli-security' ) );
			}
			$real = $target;
		}
		$bytes = file_get_contents( $backup ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		if ( false === $bytes || '' === $bytes ) {
			return new WP_Error( 'olisec_meta_backup_empty', __( 'Backup file is empty.', 'oli-security' ) );
		}
		return self::atomic_replace( $real, $bytes );
	}

	/**
	 * Deletes expired backup files that match the plugin filename pattern inside sentinel folders only.
	 *
	 * @return int Number of files removed.
	 */
	public static function purge_expired_backups() {
		$days = max( 1, (int) Olisec_Settings::get( 'meta_strip_backup_days' ) );
		$cut  = time() - ( $days * DAY_IN_SECONDS );
		$n    = 0;
		foreach ( self::known_backup_dirs() as $dir ) {
			if ( ! self::is_plugin_backup_dir( $dir ) ) {
				continue;
			}
			foreach ( scandir( $dir ) as $name ) {
				if ( ! self::is_backup_filename( $name ) ) {
					continue;
				}
				$path = trailingslashit( $dir ) . $name;
				if ( is_file( $path ) && filemtime( $path ) < $cut ) {
					wp_delete_file( $path );
					++$n;
				}
			}
		}
		return $n;
	}

	/**
	 * Processes a batch of existing attachments (all sizes + original_image).
	 *
	 * @param int  $limit   Max attachments this call.
	 * @param bool $dry_run Dry run.
	 * @return array{processed:int,stripped:int,failed:int,skipped:int,done:bool,offset:int}
	 */
	public static function process_batch( $limit = 20, $dry_run = false ) {
		$state  = get_option( self::BATCH_OPTION, array() );
		$offset = isset( $state['offset'] ) ? absint( $state['offset'] ) : 0;
		$limit  = max( 1, min( 100, (int) $limit ) );

		$query = new WP_Query(
			array(
				'post_type'              => 'attachment',
				'post_status'            => 'inherit',
				'posts_per_page'         => $limit,
				'offset'                 => $offset,
				'orderby'                => 'ID',
				'order'                  => 'ASC',
				'fields'                 => 'ids',
				'no_found_rows'          => false,
				'update_post_meta_cache' => false,
				'update_post_term_cache' => false,
			)
		);

		$processed = 0;
		$stripped  = 0;
		$failed    = 0;
		$skipped   = 0;

		foreach ( $query->posts as $attachment_id ) {
			++$processed;
			$mime  = get_post_mime_type( (int) $attachment_id );
			$group = self::group_for_mime( (string) $mime );
			if ( ! $group ) {
				++$skipped;
				continue;
			}
			$paths         = self::attachment_paths( (int) $attachment_id );
			$any_changed   = false;
			$any_attempted = false;
			foreach ( $paths as $path ) {
				$any_attempted = true;
				$result        = self::strip_file( $path, $group, $dry_run, (int) $attachment_id, ! $dry_run );
				if ( is_wp_error( $result ) ) {
					if ( 'olisec_meta_skip_gd' === $result->get_error_code() ) {
						++$skipped;
						self::log_failure( $path, $result, (string) $mime, $group, (int) $attachment_id );
						continue;
					}
					++$failed;
					if ( ! $dry_run ) {
						self::log_failure( $path, $result, (string) $mime, $group, (int) $attachment_id );
					}
				} elseif ( is_array( $result ) && ! empty( $result['changed'] ) ) {
					$any_changed = true;
				} elseif ( is_array( $result ) && ! empty( $result['would_strip'] ) ) {
					$any_changed = true;
				} elseif ( true === $result ) {
					$any_changed = true;
				}
			}
			if ( $any_changed ) {
				++$stripped;
			} elseif ( $any_attempted ) {
				++$skipped;
			} else {
				++$skipped;
			}
		}

		$new_offset = $offset + $processed;
		$done       = $processed < $limit;
		if ( $done ) {
			delete_option( self::BATCH_OPTION );
		} else {
			update_option(
				self::BATCH_OPTION,
				array(
					'offset'  => $new_offset,
					'updated' => time(),
				),
				false
			);
		}

		return array(
			'processed' => $processed,
			'stripped'  => $stripped,
			'failed'    => $failed,
			'skipped'   => $skipped,
			'done'      => $done,
			'offset'    => $done ? 0 : $new_offset,
		);
	}

	/**
	 * Resets the batch cursor.
	 *
	 * @return void
	 */
	public static function reset_batch() {
		delete_option( self::BATCH_OPTION );
	}

	/**
	 * Deletes plugin backup files (pattern-matched) inside sentinel folders, then empty folders.
	 * Never deletes unrelated files in a parent directory. Used on uninstall.
	 *
	 * @return void
	 */
	public static function delete_all_backups() {
		foreach ( self::known_backup_dirs() as $dir ) {
			self::rm_backup_tree( $dir );
		}
		delete_option( self::BACKUP_PATH_OPTION );
		delete_option( self::BACKUP_TOKEN_OPTION );
		delete_option( self::BACKUP_HISTORY_OPTION );
		delete_metadata( 'post', 0, self::BACKUP_META, '', true );
	}

	/**
	 * Removes only plugin backup files + markers inside a sentinel-guarded directory.
	 *
	 * @param string $dir Directory.
	 * @return void
	 */
	public static function rm_backup_tree( $dir ) {
		$dir = untrailingslashit( (string) $dir );
		if ( '' === $dir || ! is_dir( $dir ) ) {
			return;
		}
		if ( ! self::is_plugin_backup_dir( $dir ) ) {
			return;
		}
		$markers = array( self::BACKUP_SENTINEL, '.htaccess', 'index.php', 'web.config' );
		foreach ( scandir( $dir ) as $name ) {
			if ( '.' === $name || '..' === $name ) {
				continue;
			}
			$path = trailingslashit( $dir ) . $name;
			if ( ! is_file( $path ) && ! is_link( $path ) ) {
				continue;
			}
			if ( self::is_backup_filename( $name ) || in_array( $name, $markers, true ) ) {
				wp_delete_file( $path );
			}
		}
		$left = array_diff( scandir( $dir ), array( '.', '..' ) );
		if ( ! $left ) {
			@rmdir( $dir ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir, WordPress.PHP.NoSilencedErrors.Discouraged -- Uninstall cleanup of our own empty directory.
		}
	}

	/**
	 * Logs a strip failure / skip.
	 *
	 * @param string   $path          Path.
	 * @param WP_Error $error         Error.
	 * @param string   $mime          MIME.
	 * @param string   $group         Group.
	 * @param int      $attachment_id Attachment ID.
	 * @return void
	 */
	private static function log_failure( $path, $error, $mime, $group, $attachment_id ) {
		$data    = $error->get_error_data();
		$data    = is_array( $data ) ? $data : array();
		$context = array(
			'mime'  => $mime,
			'group' => $group,
			'error' => $error->get_error_code(),
		);
		foreach ( array( 'tmp', 'sidecar', 'path', 'restored' ) as $key ) {
			if ( array_key_exists( $key, $data ) && '' !== $data[ $key ] && null !== $data[ $key ] ) {
				$context[ $key ] = $data[ $key ];
			}
		}

		$detail = $error->get_error_message();
		if ( isset( $data['restored'] ) && ! $data['restored'] && ! empty( $data['sidecar'] ) ) {
			// Message from atomic_replace already describes the sidecar; do not claim the original was kept.
			$message = sprintf(
				/* translators: 1: file path, 2: error detail including sidecar/temp paths. */
				__( 'Could not strip metadata from %1$s: %2$s', 'oli-security' ),
				$path,
				$detail
			);
		} elseif ( ! empty( $data['tmp'] ) || ! empty( $data['sidecar'] ) ) {
			$message = sprintf(
				/* translators: 1: file path, 2: error detail (may include temp/sidecar paths). */
				__( 'Could not strip metadata from %1$s: %2$s', 'oli-security' ),
				$path,
				$detail
			);
		} else {
			$message = sprintf(
				/* translators: 1: file path, 2: error message. */
				__( 'Could not strip metadata from %1$s: %2$s. The original file was kept.', 'oli-security' ),
				$path,
				$detail
			);
		}

		$severity = 'warning';
		if ( array_key_exists( 'restored', $data ) && false === $data['restored'] ) {
			$severity = 'error';
		}

		Olisec_Activity_Log::log(
			'meta_strip_failed',
			$message,
			array(
				'severity'    => $severity,
				'object_type' => $attachment_id ? 'attachment' : 'file',
				'object_id'   => $attachment_id ? (string) (int) $attachment_id : basename( $path ),
				'context'     => $context,
			)
		);
	}
}
