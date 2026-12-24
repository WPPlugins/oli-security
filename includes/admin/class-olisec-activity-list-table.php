<?php
/**
 * Activity log list table.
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
 * Lists activity log entries with filters.
 */
class Olisec_Activity_List_Table extends WP_List_Table {

	/**
	 * Constructor.
	 */
	public function __construct() {
		parent::__construct(
			array(
				'singular' => 'olisec_event',
				'plural'   => 'olisec_events',
				'ajax'     => false,
			)
		);
	}

	/**
	 * Sanitized list filters.
	 *
	 * @param array<string, mixed>|null $source Unslashed request data; defaults to the query string (read-only display filters).
	 * @return array<string, string>
	 */
	public static function current_filters( $source = null ) {
		if ( null === $source ) {
			$source = wp_unslash( $_GET ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Read-only list filters, sanitized below.
		}
		$filters = array();
		foreach ( array( 'event', 'severity', 'user', 'ip', 's', 'date_from', 'date_to' ) as $key ) {
			$filters[ $key ] = isset( $source[ $key ] ) && is_string( $source[ $key ] ) ? sanitize_text_field( $source[ $key ] ) : '';
		}

		if ( '' !== $filters['event'] && ! array_key_exists( $filters['event'], Olisec_Activity_Log::events() ) ) {
			$filters['event'] = '';
		}
		if ( '' !== $filters['severity'] && ! array_key_exists( $filters['severity'], Olisec_Activity_Log::severities() ) ) {
			$filters['severity'] = '';
		}
		foreach ( array( 'date_from', 'date_to' ) as $key ) {
			if ( '' !== $filters[ $key ] && ! preg_match( '/^\d{4}-\d{2}-\d{2}$/', $filters[ $key ] ) ) {
				$filters[ $key ] = '';
			}
		}
		if ( '' !== $filters['ip'] && false === filter_var( $filters['ip'], FILTER_VALIDATE_IP ) ) {
			$filters['ip'] = '';
		}

		return $filters;
	}

	/**
	 * Columns.
	 *
	 * @return array<string, string>
	 */
	public function get_columns() {
		return array(
			'created_at' => __( 'Date', 'oli-security' ),
			'event'      => __( 'Event', 'oli-security' ),
			'severity'   => __( 'Severity', 'oli-security' ),
			'username'   => __( 'User', 'oli-security' ),
			'ip'         => __( 'IP address', 'oli-security' ),
			'message'    => __( 'Details', 'oli-security' ),
		);
	}

	/**
	 * Loads items.
	 *
	 * @return void
	 */
	public function prepare_items() {
		$filters  = self::current_filters();
		$per_page = 50;
		$result   = Olisec_Activity_Log::query(
			array(
				'event'     => $filters['event'],
				'severity'  => $filters['severity'],
				'user'      => $filters['user'],
				'ip'        => $filters['ip'],
				'search'    => $filters['s'],
				'date_from' => $filters['date_from'],
				'date_to'   => $filters['date_to'],
				'per_page'  => $per_page,
				'paged'     => $this->get_pagenum(),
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
	 * Filter controls.
	 *
	 * @param string $which top or bottom.
	 * @return void
	 */
	protected function extra_tablenav( $which ) {
		if ( 'top' !== $which ) {
			return;
		}
		$filters = self::current_filters();

		echo '<div class="alignleft actions olisec-filters">';

		echo '<label class="screen-reader-text" for="olisec-filter-event">' . esc_html__( 'Event', 'oli-security' ) . '</label>';
		echo '<select name="event" id="olisec-filter-event"><option value="">' . esc_html__( 'All events', 'oli-security' ) . '</option>';
		foreach ( Olisec_Activity_Log::events() as $key => $event ) {
			printf( '<option value="%1$s" %2$s>%3$s</option>', esc_attr( $key ), selected( $filters['event'], $key, false ), esc_html( $event[0] ) );
		}
		echo '</select>';

		echo '<label class="screen-reader-text" for="olisec-filter-severity">' . esc_html__( 'Severity', 'oli-security' ) . '</label>';
		echo '<select name="severity" id="olisec-filter-severity"><option value="">' . esc_html__( 'All severities', 'oli-security' ) . '</option>';
		foreach ( Olisec_Activity_Log::severities() as $key => $label ) {
			printf( '<option value="%1$s" %2$s>%3$s</option>', esc_attr( $key ), selected( $filters['severity'], $key, false ), esc_html( $label ) );
		}
		echo '</select>';

		printf( '<input type="text" name="user" value="%1$s" placeholder="%2$s" aria-label="%2$s" size="12" />', esc_attr( $filters['user'] ), esc_attr__( 'Username', 'oli-security' ) );
		printf( '<input type="text" name="ip" value="%1$s" placeholder="%2$s" aria-label="%2$s" size="14" />', esc_attr( $filters['ip'] ), esc_attr__( 'IP address', 'oli-security' ) );
		printf( '<input type="date" name="date_from" value="%1$s" aria-label="%2$s" />', esc_attr( $filters['date_from'] ), esc_attr__( 'From', 'oli-security' ) );
		printf( '<input type="date" name="date_to" value="%1$s" aria-label="%2$s" />', esc_attr( $filters['date_to'] ), esc_attr__( 'To', 'oli-security' ) );

		submit_button( __( 'Filter', 'oli-security' ), '', 'filter_action', false );
		echo '</div>';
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
			case 'created_at':
				return esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $item->created_at ) );
			case 'event':
				$events = Olisec_Activity_Log::events();
				return esc_html( isset( $events[ $item->event ] ) ? $events[ $item->event ][0] : $item->event );
			case 'severity':
				$severities = Olisec_Activity_Log::severities();
				return '<span class="olisec-severity olisec-severity-' . esc_attr( $item->severity ) . '">' . esc_html( isset( $severities[ $item->severity ] ) ? $severities[ $item->severity ] : $item->severity ) . '</span>';
			case 'username':
			case 'ip':
				if ( '' === (string) $item->$column_name ) {
					return '&mdash;';
				}
				$url = add_query_arg(
					array(
						'page'       => Olisec_Admin::SLUG,
						'tab'        => 'log',
						$column_name => $item->$column_name,
					),
					admin_url( 'options-general.php' )
				);
				return '<a href="' . esc_url( $url ) . '">' . esc_html( $item->$column_name ) . '</a>';
			case 'message':
				return esc_html( Olisec_Activity_Log::format_message( $item ) );
		}
		return '';
	}

	/**
	 * Empty message.
	 *
	 * @return void
	 */
	public function no_items() {
		esc_html_e( 'No events found.', 'oli-security' );
	}
}
