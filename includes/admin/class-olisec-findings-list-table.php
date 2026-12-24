<?php
/**
 * File findings list table.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! class_exists( 'WP_List_Table' ) ) {
	require_once Olisec_Paths::admin_include( 'class-wp-list-table.php' );
}

/**
 * Lists open file findings, executable files first.
 */
class Olisec_Findings_List_Table extends WP_List_Table {

	/**
	 * Constructor.
	 */
	public function __construct() {
		parent::__construct(
			array(
				'singular' => 'olisec_finding',
				'plural'   => 'olisec_findings',
				'ajax'     => false,
			)
		);
	}

	/**
	 * Areas.
	 *
	 * @return array<string, string>
	 */
	public static function areas() {
		return array(
			'core'       => __( 'Core', 'oli-security' ),
			'plugins'    => __( 'Plugins', 'oli-security' ),
			'themes'     => __( 'Themes', 'oli-security' ),
			'mu-plugins' => __( 'Must-use plugins', 'oli-security' ),
			'dropins'    => __( 'wp-content (drop-ins)', 'oli-security' ),
			'content'    => __( 'Other wp-content folders', 'oli-security' ),
			'uploads'    => __( 'Uploads', 'oli-security' ),
			'config'     => __( 'wp-config.php', 'oli-security' ),
			'other'      => __( 'Other folders of the site', 'oli-security' ),
		);
	}

	/**
	 * Change type labels.
	 *
	 * @return array<string, string>
	 */
	public static function change_labels() {
		return array(
			'installed' => __( 'Installed', 'oli-security' ),
			'added'     => __( 'Added', 'oli-security' ),
			'modified'  => __( 'Modified', 'oli-security' ),
			'removed'   => __( 'Removed', 'oli-security' ),
			'core'      => __( 'Core checksum mismatch', 'oli-security' ),
		);
	}

	/**
	 * Sanitized filters.
	 *
	 * @param array<string, mixed>|null $source Unslashed request data; defaults to the query string (read-only display filters).
	 * @return array{type: string, area: string, executable: string}
	 */
	public static function current_filters( $source = null ) {
		if ( null === $source ) {
			$source = wp_unslash( $_GET ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Read-only list filters, validated below.
		}
		$type = isset( $source['type'] ) && is_string( $source['type'] ) ? sanitize_key( $source['type'] ) : '';
		$area = isset( $source['area'] ) && is_string( $source['area'] ) ? sanitize_key( $source['area'] ) : '';
		return array(
			'type'       => array_key_exists( $type, self::change_labels() ) ? $type : '',
			'area'       => array_key_exists( $area, self::areas() ) ? $area : '',
			'executable' => ! empty( $source['executable'] ) ? '1' : '',
		);
	}

	/**
	 * Columns.
	 *
	 * @return array<string, string>
	 */
	public function get_columns() {
		return array(
			'cb'          => '<input type="checkbox" />',
			'path'        => __( 'File', 'oli-security' ),
			'change_type' => __( 'Change', 'oli-security' ),
			'area'        => __( 'Location', 'oli-security' ),
			'size'        => __( 'Size', 'oli-security' ),
			'mtime'       => __( 'File date', 'oli-security' ),
			'first_seen'  => __( 'First reported', 'oli-security' ),
		);
	}

	/**
	 * Loads items.
	 *
	 * @return void
	 */
	public function prepare_items() {
		$filters  = self::current_filters();
		$per_page = 100;
		$result   = Olisec_File_Scanner::query_findings(
			array(
				'type'       => $filters['type'],
				'area'       => $filters['area'],
				'executable' => (bool) $filters['executable'],
				'per_page'   => $per_page,
				'paged'      => $this->get_pagenum(),
			)
		);

		$this->items           = $result['items'];
		$this->_column_headers = array( $this->get_columns(), array(), array() );
		$this->set_pagination_args(
			array(
				'total_items' => $result['total'],
				'per_page'    => $per_page,
			)
		);
	}

	/**
	 * Filter links.
	 *
	 * @return array<string, string>
	 */
	protected function get_views() {
		$filters = self::current_filters();
		$counts  = Olisec_File_Scanner::finding_counts();
		$links   = array(
			'all'        => array( __( 'All', 'oli-security' ), $counts['total'], array(), '' === $filters['type'] && '' === $filters['area'] && '' === $filters['executable'] ),
			'executable' => array( __( 'Executable', 'oli-security' ), $counts['executable'], array( 'executable' => '1' ), '1' === $filters['executable'] ),
			'uploads'    => array( __( 'In uploads', 'oli-security' ), $counts['uploads'], array( 'area' => 'uploads' ), 'uploads' === $filters['area'] ),
		);
		foreach ( self::change_labels() as $type => $label ) {
			$links[ $type ] = array( $label, $counts[ $type ], array( 'type' => $type ), $type === $filters['type'] );
		}

		$views = array();
		foreach ( $links as $key => $link ) {
			if ( 'all' !== $key && 0 === $link[1] ) {
				continue;
			}
			$views[ $key ] = sprintf(
				'<a href="%1$s"%2$s>%3$s <span class="count">(%4$s)</span></a>',
				esc_url( Olisec_Admin::url( 'files', $link[2] ) ),
				$link[3] ? ' class="current" aria-current="page"' : '',
				esc_html( $link[0] ),
				esc_html( number_format_i18n( $link[1] ) )
			);
		}
		return $views;
	}

	/**
	 * Checkbox column.
	 *
	 * @param object $item Row.
	 * @return string
	 */
	protected function column_cb( $item ) {
		return sprintf(
			'<label class="screen-reader-text" for="olisec-finding-%1$d">%2$s</label><input type="checkbox" form="olisec-findings" id="olisec-finding-%1$d" name="finding[]" value="%1$d" />',
			(int) $item->id,
			/* translators: %s: file path. */
			esc_html( sprintf( __( 'Select %s', 'oli-security' ), $item->path ) )
		);
	}

	/**
	 * Default column output.
	 *
	 * @param object $item        Row.
	 * @param string $column_name Column.
	 * @return string
	 */
	protected function column_default( $item, $column_name ) {
		switch ( $column_name ) {
			case 'path':
				if ( 'package' === $item->kind && 'installed' === $item->change_type ) {
					return '<code>' . esc_html( $item->path ) . '</code> <span class="olisec-badge olisec-badge-exec">' . esc_html__( 'New package', 'oli-security' ) . '</span><br /><span class="description">' . esc_html( Olisec_File_Scanner::describe_install( Olisec_File_Scanner::package_details( $item ) ) ) . '</span>' . self::install_actions( $item );
				}
				$badge = $item->executable ? ' <span class="olisec-badge olisec-badge-exec">' . esc_html__( 'Executable', 'oli-security' ) . '</span>' : '';
				return '<code>' . esc_html( $item->path ) . '</code>' . $badge;
			case 'change_type':
				$labels = self::change_labels();
				return esc_html( isset( $labels[ $item->change_type ] ) ? $labels[ $item->change_type ] : $item->change_type );
			case 'area':
				$areas = self::areas();
				return esc_html( isset( $areas[ $item->area ] ) ? $areas[ $item->area ] : $item->area );
			case 'size':
				return 'package' === $item->kind ? '&mdash;' : esc_html( size_format( (int) $item->size ) );
			case 'mtime':
				return $item->mtime ? esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $item->mtime ) ) : '&mdash;';
			case 'first_seen':
				return esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $item->first_seen ) );
		}
		return '';
	}

	/**
	 * Accept, and optionally trust, buttons for one installed package.
	 *
	 * Each button posts. A link never accepts the finding.
	 *
	 * @param object $item Finding row.
	 * @return string
	 */
	private static function install_actions( $item ) {
		$accept = '<button type="submit" class="button" name="olisec_accept_one" value="' . (int) $item->id . '">' . esc_html__( 'Accept', 'oli-security' ) . '</button>';

		$details = Olisec_File_Scanner::package_details( $item );
		$type    = isset( $details['type'] ) ? (string) $details['type'] : '';
		if ( ! in_array( $type, array( 'plugin', 'theme' ), true ) ) {
			if ( isset( $item->area ) && 'themes' === $item->area ) {
				$type = 'theme';
			} elseif ( isset( $item->area ) && 'plugins' === $item->area ) {
				$type = 'plugin';
			}
		}
		if ( ! in_array( $type, array( 'plugin', 'theme' ), true ) ) {
			return '<div class="olisec-finding-actions">' . $accept . '</div>';
		}

		$trust = '<button type="submit" class="button" name="olisec_trust_one" value="' . (int) $item->id . '">' . esc_html__( 'Always trust', 'oli-security' ) . '</button>';
		return '<div class="olisec-finding-actions">' . $accept . ' ' . $trust . '</div>';
	}

	/**
	 * Empty message.
	 *
	 * @return void
	 */
	public function no_items() {
		esc_html_e( 'No unexpected file changes are waiting for review.', 'oli-security' );
	}
}
