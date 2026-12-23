<?php
/**
 * Standalone client-view regression checks: php tests/client-details.php
 */
define( 'ABSPATH', __DIR__ . '/' );
define( 'DAY_IN_SECONDS', 86400 );
define( 'HOUR_IN_SECONDS', 3600 );
define( 'MINUTE_IN_SECONDS', 60 );
define( 'STUH_CLONE_ARTIFACT_DIR', sys_get_temp_dir() );

class ViewRedirect extends RuntimeException {}
class ViewAjaxResponse extends RuntimeException {
	public function __construct( public bool $success, public array $data, public int $status ) {}
}
class WP_Error {
	public function __construct( private string $code, private string $message, private $data = null ) {}
	public function get_error_code() { return $this->code; }
	public function get_error_message() { return $this->message; }
}
class WP_REST_Response {
	public function __construct( private array $data ) {}
	public function get_data(): array { return $this->data; }
	public function header( $name, $value ): void {}
}
function rest_ensure_response( $data ) { return new WP_REST_Response( $data ); }
function __( $text, $domain = '' ) { return $text; }
function _n( $single, $plural, $count, $domain = '' ) { return 1 === $count ? $single : $plural; }
function esc_html( $value ) { return htmlspecialchars( (string) $value, ENT_QUOTES, 'UTF-8' ); }
function esc_attr( $value ) { return esc_html( $value ); }
function number_format_i18n( $value, $decimals = 0 ) { return number_format( $value, $decimals ); }
function esc_textarea( $value ) { return esc_html( $value ); }
function esc_js( $value ) { return addslashes( $value ); }
function esc_url( $value ) { return esc_html( $value ); }
function esc_url_raw( $value ) { return trim( $value ); }
function esc_html__( $text, $domain = '' ) { return esc_html( $text ); }
function esc_attr__( $text, $domain = '' ) { return esc_attr( $text ); }
function esc_html_e( $text, $domain = '' ) { echo esc_html( $text ); }
function esc_attr_e( $text, $domain = '' ) { echo esc_attr( $text ); }
function add_action( ...$args ) {}
function add_filter( ...$args ) {}
function register_activation_hook( ...$args ) {}
function plugin_basename( $file ) { return basename( $file ); }
function plugin_dir_path( $file ) { return dirname( $file ) . '/'; }
function plugin_dir_url( $file ) { return 'https://host.example/wp-content/plugins/switch-theme-updater-host/'; }
function current_user_can( $capability ) { return $GLOBALS['authorized'] ?? true; }
function is_wp_error( $value ) { return $value instanceof WP_Error; }
function wp_die( $message ) { throw new RuntimeException( $message ); }
function wp_unslash( $value ) { return $value; }
function sanitize_text_field( $value ) { return trim( strip_tags( $value ) ); }
function sanitize_key( $value ) { return preg_replace( '/[^a-z0-9_-]/', '', strtolower( $value ) ); }
function sanitize_html_class( $value ) { return preg_replace( '/[^A-Za-z0-9_-]/', '', $value ); }
function is_email( $value ) { return false !== filter_var( $value, FILTER_VALIDATE_EMAIL ); }
function get_option( $key, $default = false ) { return $GLOBALS['options'][ $key ] ?? $default; }
function update_option( $key, $value ) {
	if ( $GLOBALS['storage_fail'] ?? false ) { return false; }
	if ( get_option( $key ) === $value ) { return false; }
	$GLOBALS['options'][ $key ] = $value;
	return true;
}
function get_transient( $key ) { return $GLOBALS['transients'][ $key ] ?? false; }
function set_transient( $key, $value, $ttl ) { $GLOBALS['transients'][ $key ] = $value; return true; }
function delete_transient( $key ) { unset( $GLOBALS['transients'][ $key ] ); }
function get_current_user_id() { return 1; }
function wp_next_scheduled( ...$args ) { return true; }
function wp_clear_scheduled_hook( ...$args ) {}
function get_current_screen() { return (object) [ 'id' => 'toplevel_page_stuh' ]; }
function get_column_headers( $screen ) { return ( new STUH_Plugin() )->client_columns(); }
function get_hidden_columns( $screen ) { return [ 'diagnostics', 'ssl' ]; }
function admin_url( $path ) { return 'https://host.example/wp-admin/' . $path; }
function add_query_arg( $key, $value, $url = null ) {
	$args = is_array( $key ) ? $key : [ $key => $value ];
	$url = is_array( $key ) ? $value : $url;
	$parts = explode( '?', $url, 2 );
	parse_str( $parts[1] ?? '', $query );
	return $parts[0] . '?' . http_build_query( array_merge( $query, $args ) );
}
function remove_query_arg( $key, $url ) {
	$parts = explode( '?', $url, 2 );
	parse_str( $parts[1] ?? '', $query );
	unset( $query[ $key ] );
	return $parts[0] . '?' . http_build_query( $query );
}
function wp_parse_url( $url, $component = -1 ) { return parse_url( $url, $component ); }
function wp_parse_args( $args, $defaults ) { return array_merge( $defaults, $args ); }
function wp_json_encode( $value, $flags = 0 ) { return json_encode( $value, $flags ); }
function wp_nonce_field( $action, $name = '_wpnonce' ) { echo '<input type="hidden" name="' . esc_attr( $name ) . '" value="test-nonce">'; }
function check_admin_referer( $action ) {
	if ( 'test-nonce' !== ( $_POST['_wpnonce'] ?? '' ) ) {
		wp_die( 'Invalid nonce' );
	}
}
function wp_safe_redirect( $url ) { throw new ViewRedirect( $url ); }
function check_ajax_referer( $action ) {
	return 'stuh_manage_client_plugin' === $action && 'test-nonce' === ( $_POST['_ajax_nonce'] ?? '' );
}
function wp_send_json_error( $data, $status ) { throw new ViewAjaxResponse( false, $data, $status ); }
function wp_send_json_success( $data ) { throw new ViewAjaxResponse( true, $data, 200 ); }
function trailingslashit( $url ) { return rtrim( $url, '/' ) . '/'; }
function wp_safe_remote_post( $url, $args ) {
	$GLOBALS['plugin_requests'][] = [ $url, $args ];
	return $GLOBALS['plugin_response'];
}
function wp_safe_remote_get( $url, $args ) {
	$GLOBALS['inventory_requests'][] = [ $url, $args ];
	return $GLOBALS['inventory_response'];
}
function wp_remote_retrieve_response_code( $response ) { return $response['status']; }
function wp_remote_retrieve_body( $response ) { return json_encode( $response['body'] ); }
function date_i18n( $format, $time ) { return gmdate( $format, $time ); }
function wp_date( $format, $time, $zone = null ) { return gmdate( $format, $time ); }
function wp_timezone() { return new DateTimeZone( 'UTC' ); }
function human_time_diff( $from, $to ) { return '1 hour'; }
function selected( $selected, $value ) { if ( $selected === $value ) { echo 'selected'; } }
function checked( $value ) { if ( $value ) { echo 'checked'; } }
function disabled( $value ) { if ( $value ) { echo 'disabled'; } }
function get_plugin_data( $file ) { return [ 'Version' => 'test' ]; }
function submit_button( $label ) { echo '<button type="submit">' . esc_html( $label ) . '</button>'; }

require dirname( __DIR__ ) . '/switch-theme-updater-host.php';

set_error_handler( static function( $severity, $message, $file, $line ) {
	throw new ErrorException( $message, 0, $severity, $file, $line );
} );
function expect_view( bool $condition, string $message ): void {
	if ( ! $condition ) {
		throw new RuntimeException( $message );
	}
}
function render_view(): string {
	ob_start();
	try {
		( new STUH_Plugin() )->render_clients_page();
		return ob_get_contents();
	} finally {
		ob_end_clean();
	}
}
function view_xpath( string $html ): DOMXPath {
	$document = new DOMDocument();
	$previous = libxml_use_internal_errors( true );
	$document->loadHTML( '<!doctype html><html><body>' . $html . '</body></html>' );
	libxml_clear_errors();
	libxml_use_internal_errors( $previous );
	return new DOMXPath( $document );
}
function post_view_action( string $action, array $fields = [] ): string {
	$_POST = array_merge( [ 'stuh_action' => $action, 'client_id' => 'site-1', '_wpnonce' => 'test-nonce' ], $fields );
	try {
		( new STUH_Plugin() )->handle_admin_actions();
	} catch ( ViewRedirect $redirect ) {
		$_POST = [];
		return $redirect->getMessage();
	}
	throw new RuntimeException( 'Expected action redirect' );
}

$client = [
	'id' => 'site-1', 'site_url' => 'https://first.example',
	'site_urls' => [ 'https://first.example', 'https://second.example' ],
	'enabled' => true, 'created_at' => time(), 'last_seen' => time(),
	'last_seen_ip' => '', 'api_key' => 'test-key', 'tags' => [ 'webshop' ],
];
$GLOBALS['options'] = [
	STUH_OPTION_CLIENTS => [ $client, array_merge( $client, [
		'id' => 'site-2', 'site_url' => 'https://other.example', 'site_urls' => [ 'https://other.example' ], 'enabled' => false,
	] ) ],
	STUH_OPTION_EXTERNAL_PARTIES => [ [ 'id' => 'party-1', 'name' => 'Example owner', 'email' => 'owner@example.com' ] ],
	STUH_OPTION_TELEMETRY => [ 'site-1' => [
		'received_at' => time(), 'request_type' => 'versions',
		'data' => [
			'site' => [ 'title' => 'Example <script>alert(1)</script>', 'description' => 'A test website', 'login_url' => 'https://first.example/wp-login.php', 'search_engine_visibility' => false ],
			'runtime' => [ 'wordpress' => '6.9', 'php' => '8.4.1' ],
			'pending_updates' => 2,
			'packages' => [
				'plugins' => [ [ 'name' => 'Test Plugin', 'file' => 'test/test.php', 'version' => '1.2', 'active' => true ] ],
				'themes' => [ [ 'name' => 'Test Theme', 'stylesheet' => 'test-theme', 'version' => '2.0', 'active' => false ] ],
			],
			'smtp' => [ 'configured' => true, 'delivery' => false ],
			'debug' => [ 'wp_debug' => true, 'debug_display' => true ],
			'wp_config' => [ 'post_revisions' => true, 'core_upgrade_skip_new_bundled' => false ],
		],
	] ],
];
$GLOBALS['transients'] = [
	'stuh_wp_safety_' . md5( '6.9|8.4.1' ) => [ 'status' => 'outdated', 'latest' => '6.9.1', 'update' => '6.9.1' ],
	'stuh_php_lifecycle_v2' => [ 'releases' => [], 'error' => 'Test catalogue unavailable' ],
];
$_GET = [ 'page' => 'stuh', 'stuh_search' => 'webshop', 'stuh_status' => 'enabled' ];
$_POST = [];
$list = render_view();
$xpath = view_xpath( $list );
expect_view( 2 === $xpath->query( '//tr[contains(@class,"stuh-client-row") and @data-client-id]' )->length, 'List still shows all clients' );
expect_view( 2 === $xpath->query( '//td[contains(@class,"column-site_url")]/a[contains(@href,"client_id=site-1")]' )->length, 'Domains open website details' );
expect_view( 1 === $xpath->query( '//strong[contains(@class,"stuh-client-site-title")]/a[contains(@href,"client_id=site-1")]' )->length, 'Site title opens details' );
expect_view( 1 === $xpath->query( '//td[@class="column-site"]/a[contains(@href,"client_id=site-2")]' )->length, 'Sites without telemetry have a details link' );
expect_view( strpos( $list, 'class="open-site"' ) < strpos( $list, 'class="login"' ), 'Open site precedes Login' );
expect_view( 1 === $xpath->query( '//span[@class="open-site"]/a[@href="https://first.example" and @target="_blank"]' )->length, 'Open the first URL in a new tab' );
expect_view( 2 === $xpath->query( '//td[@class="column-ssl hidden"]' )->length, 'List honors hidden columns' );
expect_view( str_contains( $list, 'value="add_client"' ), 'List retains registration form' );
expect_view( 2 === $xpath->query( '//td[contains(@class,"column-telemetry_analytics")]/a[contains(@href,"#stuh-analytics") and text()="Not connected"]' )->length, 'Analytics column shows property connection state and links to the report panel' );

// Exercise the real heading sort with numeric counts, zero users and missing reports.
$original_clients = $GLOBALS['options'][ STUH_OPTION_CLIENTS ];
putenv( 'ANALYTICS_CLIENT_ID=view-client' );
putenv( 'ANALYTICS_CLIENT_SECRET=view-secret' );
putenv( 'STUH_GOOGLE_TOKEN_KEY=0123456789abcdef0123456789abcdef' );
$connection = [ 'id' => 'view-connection', 'client_id' => 'view-client', 'access_token' => 'view-access', 'refresh_token' => 'view-refresh', 'expires_at' => time() + 3600 ];
( new ReflectionMethod( STUH_Analytics::class, 'save_connection' ) )->invoke( null, $connection );
$mappings = [];
foreach ( [ 'site-1' => 20.0, 'site-2' => 100.0, 'site-zero' => 0.0, 'site-pending' => null ] as $id => $count ) {
	if ( ! in_array( $id, [ 'site-1', 'site-2' ], true ) ) {
		$GLOBALS['options'][ STUH_OPTION_CLIENTS ][] = array_merge( $client, [ 'id' => $id ] );
	}
	$mapping = [ 'connection_id' => 'view-connection', 'property_id' => '123', 'name' => 'View property', 'hostname' => 'first.example', 'timezone' => 'UTC' ];
	$mappings[ $id ] = $mapping;
	$record = [ 'fingerprint' => hash( 'sha256', json_encode( $mapping ) ) ];
	if ( null !== $count ) {
		$record += [
			'fetched_at' => time(),
			'data' => [
				'current' => [ 'activeUsers' => $count ], 'previous' => [ 'activeUsers' => 10.0 ],
				'period' => [ 'startDate' => '2026-10-01', 'endDate' => '2026-10-28' ],
				'previous_period' => [ 'startDate' => '2026-09-03', 'endDate' => '2026-09-30' ],
			],
		];
	}
	$GLOBALS['options'][ 'stuh_google_report_' . hash( 'sha256', $id ) ] = $record;
}
$GLOBALS['options'][ STUH_OPTION_CLIENTS ][] = array_merge( $client, [ 'id' => 'site-unmapped' ] );
$GLOBALS['options']['stuh_google_mappings'] = $mappings;
$_GET['orderby'] = 'telemetry_analytics';
foreach ( [
	'asc' => [ 'site-zero', 'site-1', 'site-2', 'site-pending', 'site-unmapped' ],
	'desc' => [ 'site-2', 'site-1', 'site-zero', 'site-pending', 'site-unmapped' ],
] as $order => $expected_ids ) {
	$_GET['order'] = $order;
	$sorted = view_xpath( render_view() );
	$actual_ids = [];
	foreach ( $sorted->query( '//tr[contains(@class,"stuh-client-row") and @data-client-id]' ) as $row ) {
		$actual_ids[] = $row->getAttribute( 'data-client-id' );
	}
	expect_view( $expected_ids === $actual_ids, 'Analytics heading sorts numerically with missing counts last: ' . $order );
	expect_view( 1 === $sorted->query( '//th[contains(@class,"column-telemetry_analytics")]/a[contains(@href,"orderby=telemetry_analytics") and contains(@href,"order=' . ( 'asc' === $order ? 'desc' : 'asc' ) . '")]' )->length, 'Analytics heading toggles sort direction' );
}
foreach ( array_keys( $mappings ) as $id ) {
	unset( $GLOBALS['options'][ 'stuh_google_report_' . hash( 'sha256', $id ) ] );
}
unset( $GLOBALS['options']['stuh_google_connection'], $GLOBALS['options']['stuh_google_mappings'], $_GET['orderby'], $_GET['order'] );
$GLOBALS['options'][ STUH_OPTION_CLIENTS ] = $original_clients;

ob_start();
( new STUH_Plugin() )->render_settings_page();
$settings = ob_get_clean();
$settings_xpath = view_xpath( $settings );
expect_view( 1 === $settings_xpath->query( '//h1' )->length && 1 === $settings_xpath->query( '//section[@id="stuh-google-settings"]/h2[text()="Google Analytics"]' )->length, 'Google controls are embedded in the existing Settings page below its single page heading' );
expect_view( 1 === $settings_xpath->query( '//section[@id="stuh-google-settings"]//form/input[@name="operation" and @value="connect"]' )->length, 'Settings page includes the Google connection form' );
expect_view( 0 === $settings_xpath->query( '//form//form' )->length, 'Embedded Google settings forms are not nested in the existing settings form' );
expect_view( 1 === $settings_xpath->query( '//form/input[@name="stuh_action" and @value="save_settings"]' )->length, 'Existing host settings form remains available' );
expect_view( 1 === $settings_xpath->query( '//section[@id="stuh-gripp-settings"]/h2[text()="Gripp"]' )->length, 'Gripp connection controls are embedded in Settings' );
expect_view( 1 === $settings_xpath->query( '//section[@id="stuh-gripp-settings"]//form/input[@name="operation" and @value="connect"]' )->length, 'Settings includes the separate Gripp connection form' );

$_GET['client_id'] = 'site-1';
if ( '--render' === ( $argv[1] ?? '' ) ) {
	$_GET['client_tab'] = $argv[2] ?? 'overview';
}
$GLOBALS['transients']['stuh_pending_updates_1'] = [ 'type' => 'success', 'message' => 'Updates installed' ];
$detail = render_view();
if ( '--render' === ( $argv[1] ?? '' ) ) {
	echo '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">';
	echo '<title>Website details preview</title><style>body{margin:24px;background:#f0f0f1;color:#1d2327;font:13px/1.5 sans-serif}a{color:#2271b1}h1{font-size:24px}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:8px}button,input,textarea,select{font:inherit}.widefat{background:white}.row-actions{font-size:13px}';
	echo file_get_contents( dirname( __DIR__ ) . '/assets/css/client-sites.css' );
	echo '</style>' . $detail . '</html>';
	exit;
}
$details = [ 'overview' => $detail ];
foreach ( [ 'packages', 'forms', 'analytics', 'diagnostics' ] as $tab ) {
	$_GET['client_tab'] = $tab;
	$details[ $tab ] = render_view();
}
$tab_labels = [ 'Overview', 'Plugins & Themes', 'Forms', 'Analytics', 'Diagnostics' ];
foreach ( $details as $tab => $html ) {
	$tab_xpath = view_xpath( $html );
	$labels = [];
	foreach ( $tab_xpath->query( '//nav[@aria-label="Client site sections"]/a' ) as $link ) {
		$labels[] = $link->textContent;
		expect_view( str_contains( $link->getAttribute( 'href' ), 'client_id=site-1' ) && str_contains( $link->getAttribute( 'href' ), 'stuh_search=webshop' ) && str_contains( $link->getAttribute( 'href' ), 'stuh_status=enabled' ), 'Tab links preserve the selected client and list filters' );
	}
	expect_view( $tab_labels === $labels && 1 === $tab_xpath->query( '//nav/a[@aria-current="page" and contains(@class,"nav-tab-active") and contains(@href,"client_tab=' . $tab . '")]' )->length, 'Tabs retain the requested order and mark only the active section: ' . $tab );
	expect_view( ( 'overview' === $tab ? 4 : ( 'forms' === $tab ? 0 : 1 ) ) === $tab_xpath->query( '//section[contains(@class,"stuh-client-detail-group")]' )->length, 'Only the selected tab renders its information groups: ' . $tab );
	expect_view( ( 'forms' === $tab ? 1 : 0 ) === $tab_xpath->query( '//section[@class="stuh-gravity-forms-import"]' )->length && ( 'analytics' === $tab ? 1 : 0 ) === $tab_xpath->query( '//section[@id="stuh-analytics"]' )->length, 'Forms uploads and Analytics panels appear only in their respective tabs' );
	expect_view( ( 'forms' === $tab ? 1 : 0 ) === $tab_xpath->query( '//section[@class="stuh-client-gravity-forms"]' )->length, 'Combined form history is available only on the Forms tab' );
	expect_view( ( 'packages' === $tab ? 2 : 0 ) === $tab_xpath->query( '//table[contains(@class,"stuh-package-table")]' )->length && ( 'diagnostics' === $tab ? 1 : 0 ) === $tab_xpath->query( '//details[not(@open)]' )->length, 'Package inventories and raw diagnostics appear only in their respective tabs' );
	expect_view( ( 'overview' === $tab ? 1 : 0 ) === $tab_xpath->query( '//table[contains(@class,"stuh-client-detail-editors")]' )->length, 'Inline editors stay with their Overview controls' );
	$tab_back = $tab_xpath->query( '//a[contains(text(),"Back to Client Sites")]' )->item( 0 )->getAttribute( 'href' );
	expect_view( ! str_contains( $tab_back, 'client_id=' ) && ! str_contains( $tab_back, 'client_tab=' ), 'Back link clears detail selection and tab: ' . $tab );
}
foreach ( [ 'missing-tab', [ 'forms' ] ] as $invalid_tab ) {
	$_GET['client_tab'] = $invalid_tab;
	$fallback_xpath = view_xpath( render_view() );
	expect_view( 1 === $fallback_xpath->query( '//nav/a[@aria-current="page" and contains(@href,"client_tab=overview")]' )->length && 4 === $fallback_xpath->query( '//section[contains(@class,"stuh-client-detail-group")]' )->length, 'Unknown or malformed tab requests fall back to Overview without exposing other sections' );
}
unset( $_GET['client_tab'] );
$xpath = view_xpath( implode( '', $details ) );
$columns = ( new STUH_Plugin() )->client_columns();
expect_view( count( $columns ) === $xpath->query( '//div[contains(@class,"stuh-client-detail-field--")]' )->length, 'Every existing field appears on exactly one tab, independent of Screen Options' );
foreach ( array_keys( $columns ) as $column ) {
	expect_view( 1 === $xpath->query( '//section/div[@class="stuh-client-detail-field stuh-client-detail-field--' . $column . '"]/h3' )->length, 'Grouped field has label: ' . $column );
}
expect_view( 0 === $xpath->query( '//table//section' )->length, 'Detail cards are not nested in the list table' );
expect_view( 0 === $xpath->query( '//form//form' )->length, 'Action forms are not nested' );
expect_view( ! str_contains( $detail, 'other.example' ), 'Only the selected website is shown' );
expect_view( ! str_contains( $detail, 'id="stuh-client-search"' ) && ! str_contains( $detail, 'value="add_client"' ), 'Hide list-only controls on details' );
expect_view( str_contains( $detail, 'Updates installed' ), 'Action notices appear on the details page' );
expect_view( ! str_contains( $detail, '<script>alert(1)</script>' ), 'Reported titles are escaped' );
expect_view( 2 === $xpath->query( '//section[contains(@class,"--packages")]//table' )->length, 'Themes and plugins have separate tables' );
expect_view( 1 === $xpath->query( '//table[contains(@class,"--themes")]//tr[td/strong[text()="Test Theme"]]/td[text()="2.0"]' )->length, 'Theme table shows version' );
expect_view( 1 === $xpath->query( '//table[contains(@class,"--themes")]//tr[td/strong[text()="Test Theme"]]/td[text()="No"]' )->length, 'Theme table shows inactive status' );
expect_view( 1 === $xpath->query( '//table[contains(@class,"--plugins")]//tr[td/strong[text()="Test Plugin"]]/td[text()="Yes"]' )->length, 'Plugin table shows active status' );
expect_view( strpos( $details['packages'], 'stuh-package-table--themes' ) < strpos( $details['packages'], 'stuh-package-table--plugins' ), 'Themes appear before plugins' );
expect_view( 0 === $xpath->query( '//section[contains(@class,"--packages")]//details' )->length, 'Package tables are never collapsed' );
expect_view( 1 === $xpath->query( '//details[not(@open)]' )->length, 'Only raw diagnostics are collapsed initially' );
foreach ( [ 'toggle_client', 'delete_client', 'refresh_client_diagnostics', 'check_client_ssl', 'bulk_update_clients', 'install_wordpress_update', 'install_pending_updates', 'retry_failed_smtp_emails', 'disable_debugging', 'toggle_search_engine_visibility', 'set_post_revisions', 'skip_new_bundled_themes', 'edit_client_urls', 'edit_client_tags', 'assign_external_party' ] as $action ) {
	expect_view( $xpath->query( '//form/input[@name="stuh_action" and @value="' . $action . '"]' )->length > 0, 'Action available: ' . $action );
}
expect_view( 0 === $xpath->query( '//form[not(input[@name="_wpnonce"])]' )->length, 'Every action form has a nonce' );
$saved_query = $_GET;
$_GET['client_tab'] = 'packages';
$client_data = &$GLOBALS['options'][ STUH_OPTION_TELEMETRY ]['site-1']['data'];
$client_data['runtime']['updater'] = '2.12.0';
$client_data['packages']['plugins'][] = [ 'name' => 'Inactive Plugin', 'file' => 'inactive.php', 'active' => false ];
$client_data['packages']['plugins'][] = [ 'name' => 'Protected Updater', 'file' => 'switch-theme-updater/switch-theme-updater.php', 'active' => true ];
$actions_xpath = view_xpath( render_view() );
foreach ( [ 'test/test.php' => 'deactivate', 'inactive.php' => 'uninstall' ] as $file => $operation ) {
	expect_view( 1 === $actions_xpath->query( '//table[contains(@class,"--plugins")]//form[input[@name="_ajax_nonce"] and input[@name="client_id" and @value="site-1"] and input[@name="file" and @value="' . $file . '"] and input[@name="operation" and @value="' . $operation . '"]]' )->length, 'Client details offer the appropriate remote action for the exact plugin file' );
}
expect_view( 0 === $actions_xpath->query( '//table[contains(@class,"--themes")]//form | //tr[td/strong[text()="Protected Updater"]]//form | //form//form' )->length, 'Themes and protected plugins have no remote actions, and forms are not nested' );
expect_view( ! str_contains( $list, 'stuh_manage_client_plugin' ) && ! str_contains( $details['packages'], 'stuh_manage_client_plugin' ), 'List dialogs and clients with no reported updater version offer no action forms' );
array_pop( $client_data['packages']['plugins'] );
array_pop( $client_data['packages']['plugins'] );
unset( $client_data['runtime']['updater'], $client_data );
$_GET = $saved_query;
$back = $xpath->query( '//a[contains(text(),"Back to Client Sites")]' )->item( 0 )->getAttribute( 'href' );
expect_view( ! str_contains( $back, 'client_id' ) && str_contains( $back, 'stuh_search=webshop' ) && str_contains( $back, 'stuh_status=enabled' ), 'Back link preserves list filters, not detail selection' );
expect_view( 1 === $xpath->query( '//form[@enctype="multipart/form-data" and input[@name="stuh_action" and @value="import_gravity_forms"] and input[@name="client_id" and @value="site-1"] and input[@name="_wpnonce"]]//input[@type="file" and @name="gravity_forms_file" and @accept=".json,application/json"]' )->length, 'Client details offer a nonce-protected JSON upload tied to the selected client' );
expect_view( ! str_contains( $list, 'value="import_gravity_forms"' ), 'History upload is not repeated on the client list' );
expect_view( str_contains( $details['forms'], 'No Gravity Forms report received yet.' ) && ! str_contains( $details['forms'], '<table id="stuh-client-gravity-forms"' ), 'The Forms tab distinguishes missing history from zero entries' );
$import_forms = static fn( string $id, string $json ) => ( new ReflectionMethod( STUH_Plugin::class, 'import_gravity_forms_json' ) )->invoke( null, $id, $json );
$GLOBALS['options'][ STUH_OPTION_TELEMETRY ]['site-1']['gravity_forms'] = [
	'received_at' => 100,
	'forms' => [
		[ 'form_id' => 1, 'form_title' => 'Contact live', 'months' => [ '2026-10' => 8, '2026-11' => 7 ] ],
		[ 'form_id' => 3, 'form_title' => 'Reported only', 'months' => [ '2025-01' => 4 ] ],
	],
];
$before_import = STUH_Plugin::get_telemetry()['site-1'];
expect_view( true === $import_forms( 'site-1', '[{"form_id":1,"form_title":"Contact","months":{"2024-12":12,"2026-10":8},"entries":[{"email":"must-not-be-saved"}]}]' ), 'Import historical form counts using the client-reported array format' );
expect_view( array_diff_key( STUH_Plugin::get_telemetry()['site-1'], [ 'gravity_forms_import' => true ] ) === $before_import && ! str_contains( json_encode( STUH_Plugin::get_telemetry() ), 'must-not-be-saved' ), 'Imports preserve client-reported history, diagnostics and real last-received metadata and discard submission fields' );
$_GET['client_tab'] = 'forms';
$forms_xpath = view_xpath( render_view() );
expect_view( '8' === $forms_xpath->query( '//table[@id="stuh-client-gravity-forms"]//tr[th="October 2026"]/td[1]' )->item( 0 )->textContent && 0 === $forms_xpath->query( '//table[@id="stuh-client-gravity-forms"]//tr[th="October 2026"]/td[1]/em' )->length && '12' === $forms_xpath->query( '//table[@id="stuh-client-gravity-forms"]//tr[th="December 2024"]/td[1]/em' )->item( 0 )->textContent, 'Equal counts use normal reported styling while imported-only counts are italicized' );
unset( $_GET['client_tab'] );
expect_view( true === $import_forms( 'site-2', '{"gravity_forms":[{"form_id":1,"form_title":"Other site","months":{"2024-12":99}}]}' ) && ! isset( STUH_Plugin::get_telemetry()['site-2']['received_at'] ), 'Accept a gravity_forms envelope for a site without prior telemetry without inventing a live report receipt' );
expect_view( true === $import_forms( 'site-1', '{"gravity_forms":[{"form_id":1,"form_title":"Contact renamed","months":{"2024-12":3,"2026-10":10,"2025-01":0}},{"form_id":2,"form_title":"Appointment","months":{"2025-01":5}}]}' ), 'Replace the previous uploaded snapshot, accepting lower historical counts in a new import' );
$imported_forms = STUH_Plugin::get_telemetry()['site-1']['gravity_forms_import']['forms'];
expect_view( [
	[ 'form_id' => 1, 'form_title' => 'Contact renamed', 'months' => [ '2024-12' => 3, '2026-10' => 10, '2025-01' => 0 ] ],
	[ 'form_id' => 2, 'form_title' => 'Appointment', 'months' => [ '2025-01' => 5 ] ],
] === $imported_forms && 99 === STUH_Plugin::get_telemetry()['site-2']['gravity_forms_import']['forms'][0]['months']['2024-12'] && $before_import['gravity_forms'] === STUH_Plugin::get_telemetry()['site-1']['gravity_forms'], 'Store imports separately, replace old uploaded counts, and leave all reported history and other clients untouched' );
$combined = STUH_Plugin::get_gravity_forms_report( 'site-1' );
expect_view( [
	[ 'form_id' => 1, 'form_title' => 'Contact live', 'months' => [ '2024-12' => 3, '2026-10' => 10, '2025-01' => 0, '2026-11' => 7 ] ],
	[ 'form_id' => 2, 'form_title' => 'Appointment', 'months' => [ '2025-01' => 5 ] ],
	[ 'form_id' => 3, 'form_title' => 'Reported only', 'months' => [ '2025-01' => 4 ] ],
] === $combined['forms'] && STUH_Plugin::get_telemetry()['site-1']['gravity_forms_import']['received_at'] === $combined['received_at'], 'Combine source maxima per form and month, union forms and months, prefer live titles and keep actual source timestamps' );
$before_render = STUH_Plugin::get_telemetry();
$_GET['client_tab'] = 'forms';
$forms_xpath = view_xpath( render_view() );
expect_view( '10' === $forms_xpath->query( '//table[@id="stuh-client-gravity-forms"]//tr[th="October 2026"]/td[1]/em' )->item( 0 )->textContent && '7' === $forms_xpath->query( '//table[@id="stuh-client-gravity-forms"]//tr[th="November 2026"]/td[1]' )->item( 0 )->textContent && 0 === $forms_xpath->query( '//table[@id="stuh-client-gravity-forms"]//tr[th="November 2026"]/td[1]/em' )->length, 'The client Forms table italicizes imported maxima and keeps higher or exclusively live-reported values normal' );
expect_view( '0' === $forms_xpath->query( '//table[@id="stuh-client-gravity-forms"]//tr[th="January 2025"]/td[1]/em' )->item( 0 )->textContent && '5' === $forms_xpath->query( '//table[@id="stuh-client-gravity-forms"]//tr[th="January 2025"]/td[2]/em' )->item( 0 )->textContent && '4' === $forms_xpath->query( '//table[@id="stuh-client-gravity-forms"]//tr[th="January 2025"]/td[3]' )->item( 0 )->textContent, 'Imported zeros remain explicit italic zeros and forms unique to each source are separate columns' );
expect_view( 24 === $forms_xpath->query( '//table[@id="stuh-client-gravity-forms"]/tbody/tr' )->length && 3 === $forms_xpath->query( '//table[@id="stuh-client-gravity-forms"]//tr[th="February 2025"]/td[text()="-"]' )->length && 0 === $forms_xpath->query( '//table[@id="stuh-client-gravity-forms"]//tr[th="February 2025"]//em' )->length && 'November 2026' === $forms_xpath->query( '//table[@id="stuh-client-gravity-forms"]/tbody/tr[1]/th' )->item( 0 )->textContent, 'The monthly table includes missing months as non-italic dashes and sorts newest first' );
expect_view( $before_render === STUH_Plugin::get_telemetry(), 'Rendering combined history never changes either source' );
$_GET['client_id'] = 'site-2';
$other_forms_xpath = view_xpath( render_view() );
expect_view( '99' === $other_forms_xpath->query( '//table[@id="stuh-client-gravity-forms"]//tr[th="December 2024"]/td/em' )->item( 0 )->textContent && 1 === $other_forms_xpath->query( '//table[@id="stuh-client-gravity-forms"]/tbody/tr' )->length, 'Imported-only clients display their own history entirely in italics without leaking another site\'s counts' );
$_GET['client_id'] = 'site-1';
unset( $_GET['client_tab'] );
$GLOBALS['options']['stuh_fmp_project_sites_99'] = [ 'site-1', 'site-2' ];
$fmp_sites = ( new ReflectionMethod( STUH_Gripp::class, 'linked_gravity_forms' ) )->invoke( null, 99 );
expect_view( $combined === $fmp_sites[0]['report'] && STUH_Plugin::get_telemetry()['site-2']['gravity_forms_import'] === $fmp_sites[1]['report'], 'FMP receives combined source data for each linked site, including imported-only sites' );
$combined_matrix = ( new ReflectionMethod( STUH_Gripp::class, 'gravity_forms_word_matrix' ) )->invoke( null, $combined['forms'], '2026-10', 'font-family:Montserrat,Arial,sans-serif;font-size:10pt;' );
$combined_xpath = view_xpath( $combined_matrix );
expect_view( '10' === $combined_xpath->query( '//tr[th/strong="OKT"]/td[last()]' )->item( 0 )->textContent && '9' === $combined_xpath->query( '//tr[th="JAN" and td="5"]/td[last()]' )->item( 0 )->textContent, 'Word matrix totals use the maximum overlapping count and combine distinct forms from both sources without double counting' );
unset( $GLOBALS['options']['stuh_fmp_project_sites_99'] );
$replacement = '[{"form_id":1,"form_title":"Contact renamed","months":{"2026-10":2}}]';
$import_forms( 'site-1', $replacement );
expect_view( [ [ 'form_id' => 1, 'form_title' => 'Contact renamed', 'months' => [ '2026-10' => 2 ] ] ] === STUH_Plugin::get_telemetry()['site-1']['gravity_forms_import']['forms'] && 8 === STUH_Plugin::get_gravity_forms_report( 'site-1' )['forms'][0]['months']['2026-10'] && ! isset( STUH_Plugin::get_gravity_forms_report( 'site-1' )['forms'][0]['months']['2024-12'] ) && 2 === count( STUH_Plugin::get_gravity_forms_report( 'site-1' )['forms'] ), 'A replacement removes omitted imported-only months and forms, and falls back to the untouched reported count when the new upload is lower' );
$_GET['client_tab'] = 'forms';
$replaced_forms = view_xpath( render_view() );
expect_view( '8' === $replaced_forms->query( '//table[@id="stuh-client-gravity-forms"]//tr[th="October 2026"]/td[1]' )->item( 0 )->textContent && 0 === $replaced_forms->query( '//table[@id="stuh-client-gravity-forms"]//em' )->length && 0 === $replaced_forms->query( '//table[@id="stuh-client-gravity-forms"]//tr[th="December 2024"]' )->length && 3 === $replaced_forms->query( '//table[@id="stuh-client-gravity-forms"]/thead/tr/th' )->length, 'Re-uploading lower counts immediately restores normal reported numbers and removes obsolete imported-only months and forms from the table' );
unset( $_GET['client_tab'] );
$import_forms( 'site-1', '[]' );
expect_view( [] === STUH_Plugin::get_telemetry()['site-1']['gravity_forms_import']['forms'] && $before_import['gravity_forms']['forms'] === STUH_Plugin::get_gravity_forms_report( 'site-1' )['forms'], 'An empty upload clears only the imported snapshot, retaining all client-reported history' );
expect_view( true === $import_forms( 'site-1', '[]' . str_repeat( ' ', 1048574 ) ), 'Accept a valid JSON file exactly at the 1 MB size limit' );
$import_forms( 'site-1', $replacement );
$import_forms( 'site-1', $replacement );
expect_view( 2 === STUH_Plugin::get_telemetry()['site-1']['gravity_forms_import']['forms'][0]['months']['2026-10'] && $before_import['gravity_forms'] === STUH_Plugin::get_telemetry()['site-1']['gravity_forms'], 'Repeated uploads do not add counts or mutate reported history' );
foreach ( [ '{', 'null', '{}', '{"gravity_forms":{}}', '[{"form_id":1,"form_title":"Bad","months":[]}]', '[{"form_id":1,"form_title":"Bad","months":{"2025-13":1}}]', '[{"form_id":1,"form_title":"Bad","months":{"2025-01":-1}}]', str_repeat( ' ', 1048577 ) ] as $invalid_json ) {
	$before = STUH_Plugin::get_telemetry();
	expect_view( is_wp_error( $import_forms( 'site-1', $invalid_json ) ) && $before === STUH_Plugin::get_telemetry(), 'Reject malformed, invalid or oversized imports atomically' );
}
expect_view( is_wp_error( $import_forms( 'unknown', '[]' ) ), 'Do not import into removed or unknown client sites' );
$before = STUH_Plugin::get_telemetry();
$GLOBALS['storage_fail'] = true;
$failed_import = $import_forms( 'site-1', '[{"form_id":3,"form_title":"Not saved","months":{"2025-01":1}}]' );
unset( $GLOBALS['storage_fail'] );
expect_view( is_wp_error( $failed_import ) && 'Could not save Gravity Forms history. Please try again.' === $failed_import->get_error_message() && $before === STUH_Plugin::get_telemetry(), 'Storage failures are explicit and preserve all previous telemetry' );
foreach ( [
	[ [], [], 'The JSON upload failed.' ],
	[ [], [ 'gravity_forms_file' => [ 'error' => UPLOAD_ERR_INI_SIZE ] ], 'The JSON upload failed.' ],
	[ [], [ 'gravity_forms_file' => [ 'error' => UPLOAD_ERR_OK, 'name' => 'data.php', 'tmp_name' => __FILE__ ] ], 'Please upload a valid .json file.' ],
	[ [], [ 'gravity_forms_file' => [ 'error' => UPLOAD_ERR_OK, 'name' => 'data.json', 'tmp_name' => __FILE__ ] ], 'Please upload a valid .json file.' ],
	[ [ '_wpnonce' => 'wrong' ], [], 'Invalid nonce' ],
	[ [ 'client_id' => 'unknown' ], [], 'The selected client site could not be found.' ],
] as [ $fields, $files, $message ] ) {
	$_FILES = $files;
	try {
		post_view_action( 'import_gravity_forms', $fields );
		throw new LogicException( 'Invalid file import was accepted' );
	} catch ( RuntimeException $error ) {
		expect_view( str_starts_with( $error->getMessage(), $message ) && $before === STUH_Plugin::get_telemetry(), 'Validate upload errors, real upload provenance, nonce and client before changing history' );
	} finally {
		$_POST = [];
		$_FILES = [];
	}
}
$GLOBALS['authorized'] = false;
try {
	post_view_action( 'import_gravity_forms' );
	throw new LogicException( 'Unauthorized import was accepted' );
} catch ( RuntimeException $error ) {
	expect_view( 'Insufficient permissions' === $error->getMessage() && $before === STUH_Plugin::get_telemetry(), 'Non-administrators cannot import historical client data' );
} finally {
	$_POST = [];
	unset( $GLOBALS['authorized'] );
}

$_GET['client_id'] = 'site-2';
$without_report = render_view();
expect_view( str_contains( $without_report, '<h1>other.example</h1>' ), 'Clients without telemetry still have a details page' );
expect_view( ! str_contains( $without_report, 'class="login"' ), 'Do not invent a login URL' );
$_GET['client_tab'] = 'packages';
expect_view( 2 === substr_count( render_view(), 'None reported.' ), 'The inventory tab retains both explicit empty states for clients without telemetry' );
$_GET['client_tab'] = 'diagnostics';
expect_view( str_contains( render_view(), 'None received' ), 'The Diagnostics tab has an explicit empty state for clients without telemetry' );
$redirect = post_view_action( 'toggle_client', [ 'client_id' => 'site-2' ] );
expect_view( str_contains( $redirect, 'client_id=site-2' ) && str_contains( $redirect, 'client_tab=diagnostics' ), 'Client actions preserve the selected details tab on redirect' );
post_view_action( 'toggle_client', [ 'client_id' => 'site-2' ] );
unset( $_GET['client_tab'] );
$_GET['client_id'] = 'site-1';
$redirect = post_view_action( 'edit_client_tags', [ 'client_tags' => 'updated, maintenance' ] );
expect_view( str_contains( $redirect, 'client_id=site-1' ), 'Editing returns to website details' );
expect_view( [ 'updated', 'maintenance' ] === STUH_Plugin::get_clients()[0]['tags'], 'Tag edit persists' );
$redirect = post_view_action( 'edit_client_urls', [ 'site_urls_raw' => "https://changed.example\nhttps://second.example" ] );
expect_view( str_contains( $redirect, 'client_id=site-1' ) && 'https://changed.example' === STUH_Plugin::get_clients()[0]['site_url'], 'URL editing persists and stays on details' );
post_view_action( 'assign_external_party', [ 'connection_type' => 'domain', 'external_party_id' => 'party-1' ] );
expect_view( 'party-1' === STUH_Plugin::get_clients()[0]['domain_external_party_id'], 'Ownership editing persists' );
post_view_action( 'toggle_client' );
$disabled = render_view();
expect_view( str_contains( $disabled, '>Enable</button>' ) && ! str_contains( $disabled, 'value="refresh_client_diagnostics"' ), 'Disabled client retains access controls and existing action gating' );
expect_view( str_contains( $disabled, 'Example owner' ), 'Updated owner appears on details' );
$redirect = post_view_action( 'delete_client' );
expect_view( ! str_contains( $redirect, 'client_id=' ) && 1 === count( STUH_Plugin::get_clients() ), 'Deletion persists and returns to list' );
expect_view( ! isset( STUH_Plugin::get_telemetry()['site-1'] ), 'Deleting a client removes both its reported and imported form history' );
try {
	render_view();
	throw new LogicException( 'Missing client was not rejected' );
} catch ( RuntimeException $error ) {
	expect_view( 'The selected client site could not be found.' === $error->getMessage(), 'Unknown client produces an explicit error' );
}
$GLOBALS['authorized'] = false;
try {
	render_view();
	throw new LogicException( 'Unauthorized details access was not rejected' );
} catch ( RuntimeException $error ) {
	expect_view( 'Insufficient permissions' === $error->getMessage(), 'Details require administrator access' );
}

$render_plugins = static function( array $args = [] ): string {
	$_GET = [ 'page' => 'stuh-plugins' ] + $args;
	ob_start();
	try {
		( new STUH_Plugin() )->render_plugins_page();
		return ob_get_contents();
	} finally {
		ob_end_clean();
	}
};
try {
	$render_plugins();
	throw new LogicException( 'Unauthorized inventory access was not rejected' );
} catch ( RuntimeException $error ) {
	expect_view( 'Insufficient permissions' === $error->getMessage(), 'Plugin inventory requires administrator access' );
}
unset( $GLOBALS['authorized'] );
expect_view( str_contains( $render_plugins(), 'No client plugins reported yet.' ), 'Plugin inventory has an empty state' );

$shared = [ 'file' => 'shared/shared.php', 'name' => 'Shared & Co', 'version' => '1.2', 'active' => true ];
$GLOBALS['options'][ STUH_OPTION_CLIENTS ] = [
	$client,
	[ 'id' => 'site-2', 'site_url' => 'https://other.example', 'enabled' => false ],
	[ 'id' => 'site-3', 'site_url' => 'https://empty.example' ],
	[ 'id' => 'site-4', 'site_url' => 'https://unreported.example' ],
];
$GLOBALS['options'][ STUH_OPTION_TELEMETRY ] = [
	'site-1' => [ 'data' => [ 'runtime' => [ 'updater' => '2.12.0' ], 'packages' => [ 'plugins' => [
		[ 'file' => 'different.php', 'name' => 'Shared & Co', 'active' => false ],
		$shared,
		$shared,
	] ] ] ],
	'site-2' => [ 'data' => [ 'packages' => [ 'plugins' => [
		array_replace( $shared, [ 'version' => '2.0', 'active' => false ] ),
		[ 'file' => 'disabled-only.php', 'name' => 'Disabled only' ],
	] ] ] ],
	'site-3' => [ 'data' => [ 'packages' => [ 'plugins' => [] ] ] ],
	'removed' => [ 'data' => [ 'packages' => [ 'plugins' => [ [ 'file' => 'removed.php' ] ] ] ] ],
];
$disabled_inventory = $render_plugins();
$disabled_xpath = view_xpath( $disabled_inventory );
$disabled_counts = [];
foreach ( $disabled_xpath->query( '//tr[th//a[contains(@href,"stuh_plugin=shared%2Fshared.php")]]/td' ) as $cell ) {
	$disabled_counts[] = $cell->textContent;
}
expect_view( str_contains( $disabled_inventory, '2 of 3 enabled client sites' ) && [ '1', '1', '0', '1', 'Needs Review' ] === $disabled_counts && ! str_contains( $disabled_inventory, 'Disabled only' ), 'Disabled clients affect neither inventory counts nor which unclassified plugins appear' );
$disabled_xpath = view_xpath( $render_plugins( [ 'stuh_plugin' => $shared['file'] ] ) );
expect_view( 1 === $disabled_xpath->query( '//tbody/tr' )->length && 0 === $disabled_xpath->query( '//tbody//a[contains(@href,"client_id=site-2")]' )->length, 'Plugin details omit disabled sites' );
$disabled_xpath = view_xpath( $render_plugins( [ 'stuh_install' => '1' ] ) );
expect_view( 0 === $disabled_xpath->query( '//input[@name="client_ids[]" and @value="site-2"]' )->length, 'The install selection omits disabled sites entirely' );
array_pop( $GLOBALS['options'][ STUH_OPTION_TELEMETRY ]['site-2']['data']['packages']['plugins'] );
$GLOBALS['options'][ STUH_OPTION_CLIENTS ][1]['enabled'] = true;
$inventory = $render_plugins();
$xpath     = view_xpath( $inventory );
expect_view( str_contains( $inventory, '3 of 4 enabled client sites' ) && 2 === $xpath->query( '//tbody/tr' )->length, 'Inventory excludes removed clients and distinguishes plugins with the same name by plugin file' );
expect_view( 0 === $xpath->query( '//tbody/tr/th/code' )->length && 'Shared & Co' === trim( $xpath->query( '//tbody/tr[1]/th' )->item( 0 )->textContent ), 'Plugin inventory shows the plugin name without the file path' );
$counts = [];
foreach ( $xpath->query( '//tbody/tr[1]/td' ) as $cell ) {
	$counts[] = $cell->textContent;
}
expect_view( [ '2', '1', '1', '1', 'Needs Review' ] === $counts, 'Most-installed plugin is sorted first, counted once per site, excludes sites without reports from Not Installed, and starts unclassified' );
$installed_heading = '//th[a[normalize-space(.)="Installed"]]';
expect_view( 6 === $xpath->query( '//thead/th/a | //thead/tr/th/a' )->length && 1 === $xpath->query( $installed_heading . '[@aria-sort="descending"]' )->length, 'Inventory headings are sortable and identify the current direction' );
parse_str( parse_url( $xpath->query( $installed_heading . '/a' )->item( 0 )->getAttribute( 'href' ), PHP_URL_QUERY ), $ascending );
$sorted = view_xpath( $render_plugins( $ascending ) );
expect_view( 1 === $sorted->query( $installed_heading . '[@aria-sort="ascending"]/a[contains(@href,"order=desc")]' )->length && 1 === $sorted->query( '//tbody/tr[1]/th//a[contains(@href,"stuh_plugin=different.php")]' )->length, 'Clicking Installed reverses the numeric sort and links back to descending' );
$sorted = view_xpath( $render_plugins( [ 'orderby' => 'activated', 'order' => 'desc' ] ) );
expect_view( 1 === $sorted->query( '//tbody/tr[1]/th//a[contains(@href,"stuh_plugin=shared%2Fshared.php")]' )->length, 'Activated sorts by its own count' );
$link = $xpath->query( '//tbody/tr[1]//a' )->item( 0 );
parse_str( parse_url( $link->getAttribute( 'href' ), PHP_URL_QUERY ), $query );
$xpath = view_xpath( $render_plugins( $query ) );
expect_view( 1 === $xpath->query( '//h1/span[text()="Shared & Co"]' )->length && 2 === $xpath->query( '//tbody/tr' )->length, 'Plugin link opens only sites with that plugin installed' );
expect_view( 1 === $xpath->query( '//tbody/tr[th/a[contains(@href,"client_id=site-1") and contains(@href,"client_tab=packages")] and td[text()="1.2"] and td[text()="Activated"]]' )->length, 'Installed sites link to their package inventory and show reported version and activation' );
expect_view( 1 === $xpath->query( '//tbody/tr[th/a[contains(@href,"client_id=site-2")] and td[text()="2.0"] and td[text()="Deactivated"]]' )->length, 'Re-enabling a client restores its reported plugin installation' );
expect_view( 1 === $xpath->query( '//form//input[@name="client_ids[]" and @value="site-1"]' )->length && 0 === $xpath->query( '//form//input[@name="client_ids[]" and @value="site-2"]' )->length, 'Only eligible clients can be selected for bulk actions' );
$GLOBALS['options'][ STUH_OPTION_CLIENTS ][1]['api_key'] = 'another-test-key';
$GLOBALS['options'][ STUH_OPTION_TELEMETRY ]['site-2']['data']['runtime']['updater'] = '2.11.9';
$xpath = view_xpath( $render_plugins( $query ) );
expect_view( 1 === $xpath->query( '//tr[th/a[contains(@href,"client_id=site-2")] and td[text()="2.11.9"] and td[text()="Update Switch Theme Updater to 2.12.0 or later."] and not(.//input)]' )->length, 'Outdated clients remain visible with an upgrade instruction but are not selectable' );
$install_xpath = view_xpath( $render_plugins( [ 'stuh_install' => '1' ] ) );
expect_view( 1 === $install_xpath->query( '//li[contains(.,"Updater 2.11.9") and .//input[@value="site-2" and @disabled]]' )->length && 1 === $install_xpath->query( '//input[@value="site-1" and not(@disabled)]' )->length, 'Install lists unsupported clients without allowing them to be selected' );
$GLOBALS['options'][ STUH_OPTION_TELEMETRY ]['site-1']['data']['packages']['plugins'][] = [
	'file' => 'switch-media-library/switch-media-library.php', 'name' => 'Media Library',
];
$GLOBALS['options'][ STUH_OPTION_TELEMETRY ]['site-1']['data']['packages']['plugins'][] = [
	'file' => 'akismet/akismet.php', 'name' => 'Akismet', 'source' => [ 'type' => 'wordpress-org', 'slug' => 'akismet' ],
];
$list_xpath = view_xpath( $render_plugins() );
foreach ( [ [ 'Media Library', 'catalogue', 'switch-media-library' ], [ 'Akismet', 'wordpress.org', 'akismet' ] ] as [ $name, $source, $slug ] ) {
	$count_link = $list_xpath->query( '//tr[th//a[text()="' . $name . '"]]/td[4]/a[text()="2"]' )->item( 0 );
	expect_view( null !== $count_link, 'Installable plugin counts link to the install screen' );
	parse_str( parse_url( $count_link->getAttribute( 'href' ), PHP_URL_QUERY ), $install_query );
	$target_xpath = view_xpath( $render_plugins( $install_query ) );
	expect_view( 1 === $target_xpath->query( '//input[@name="source" and @value="' . $source . '"]' )->length && 1 === $target_xpath->query( '//input[@name="slug" and @value="' . $slug . '"]' )->length, 'Missing-sites install preselects the exact source and slug' );
	expect_view( 2 === $target_xpath->query( '//input[@name="client_ids[]"]' )->length && 0 === $target_xpath->query( '//input[@value="site-1" or @value="site-4" or @checked]' )->length, 'Only reporting sites missing the plugin appear and none are selected automatically' );
}
expect_view( 0 === $list_xpath->query( '//tr[th//a[text()="Shared & Co"]]/td[4]/a' )->length, 'Counts without supported sources stay plain text' );
array_pop( $GLOBALS['options'][ STUH_OPTION_TELEMETRY ]['site-1']['data']['packages']['plugins'] );
array_pop( $GLOBALS['options'][ STUH_OPTION_TELEMETRY ]['site-1']['data']['packages']['plugins'] );
unset( $GLOBALS['options'][ STUH_OPTION_TELEMETRY ]['site-2']['data']['runtime'] );
$xpath = view_xpath( $render_plugins( $query ) );
expect_view( 1 === $xpath->query( '//tr[th/a[contains(@href,"client_id=site-2")] and td[text()="Not reported"] and td[contains(text(),"Refresh client diagnostics")] and not(.//input)]' )->length, 'An unknown client version is shown and excluded from selection' );
try {
	$render_plugins( [ 'stuh_plugin' => 'missing.php' ] );
	throw new LogicException( 'Missing plugin was not rejected' );
} catch ( RuntimeException $error ) {
	expect_view( 'This plugin could not be found in the reported inventories.' === $error->getMessage(), 'Unknown plugins produce an explicit error' );
}

$manage_plugin = static function( array $args ): ViewAjaxResponse {
	$_POST = $args + [ '_ajax_nonce' => 'test-nonce', 'client_id' => 'site-1', 'file' => 'shared/shared.php' ];
	try {
		( new STUH_Plugin() )->ajax_manage_client_plugin();
	} catch ( ViewAjaxResponse $response ) {
		return $response;
	} finally {
		$_POST = [];
	}
	throw new LogicException( 'No AJAX response' );
};
$GLOBALS['options'][ STUH_OPTION_TELEMETRY ]['site-1']['gravity_forms_import'] = [ 'existing' => true ];
$GLOBALS['plugin_requests'] = [];
expect_view( 403 === $manage_plugin( [ 'operation' => 'uninstall', '_ajax_nonce' => 'invalid' ] )->status, 'Plugin mutations require a nonce' );
$missing_version = $manage_plugin( [ 'operation' => 'deactivate', 'client_id' => 'site-2' ] );
expect_view( 400 === $missing_version->status && str_contains( $missing_version->data['message'], 'not reported' ) && ! $GLOBALS['plugin_requests'], 'Requests for clients without a known version are blocked before contacting the client' );
$GLOBALS['options'][ STUH_OPTION_TELEMETRY ]['site-2']['data']['runtime']['updater'] = '2.11.9';
$old_version = $manage_plugin( [ 'operation' => 'deactivate', 'client_id' => 'site-2' ] );
expect_view( 400 === $old_version->status && str_contains( $old_version->data['message'], '2.12.0' ) && ! $GLOBALS['plugin_requests'], 'Direct requests cannot bypass the minimum updater version' );
$GLOBALS['options'][ STUH_OPTION_CLIENTS ][1]['enabled'] = false;
expect_view( 400 === $manage_plugin( [ 'operation' => 'deactivate', 'client_id' => 'site-2' ] )->status && ! $GLOBALS['plugin_requests'], 'Disabled clients cannot be mutated' );
$GLOBALS['plugin_response'] = [ 'status' => 404, 'body' => [ 'code' => 'rest_no_route' ] ];
expect_view( str_contains( $manage_plugin( [ 'operation' => 'uninstall' ] )->data['message'], 'Update Switch Theme Updater' ), 'Older clients give an actionable error' );
$GLOBALS['plugin_response'] = [ 'status' => 200, 'body' => [ 'operation' => 'deactivate', 'file' => $shared['file'], 'plugins' => [ $shared ] ] ];
$before = STUH_Plugin::get_telemetry();
$unconfirmed = $manage_plugin( [ 'operation' => 'deactivate' ] );
expect_view( ! $unconfirmed->success && true === $unconfirmed->data['verify'] && $before === STUH_Plugin::get_telemetry(), 'An ambiguous action requests verification without rewriting inventory' );
$inactive = array_replace( $shared, [ 'active' => false ] );
$GLOBALS['plugin_response']['body']['plugins'] = [ $inactive ];
expect_view( $manage_plugin( [ 'operation' => 'deactivate' ] )->success, 'A confirmed plugin mutation succeeds' );
$after = STUH_Plugin::get_telemetry()['site-1'];
expect_view( [ $inactive ] === $after['data']['packages']['plugins'] && $after['gravity_forms_import'] === $before['site-1']['gravity_forms_import'], 'Successful mutations update the inventory without replacing other telemetry' );
[ $url, $request ] = end( $GLOBALS['plugin_requests'] );
expect_view( 'https://first.example/wp-json/stu-client/v1/plugins/manage' === $url && true === $request['sslverify'] && 0 === $request['redirection'] && 'test-key' === $request['headers']['X-STU-Key'], 'Mutations only send the configured client key over verified HTTPS without redirects' );
$GLOBALS['plugin_response']['body'] = [ 'operation' => 'install', 'file' => $inactive['file'], 'plugins' => [ $inactive ] ];
expect_view( $manage_plugin( [ 'operation' => 'install', 'source' => 'catalogue', 'slug' => 'shared' ] )->success, 'Install works by catalogue slug without depending on an installed file' );
expect_view( [ 'operation' => 'install', 'source' => 'catalogue', 'slug' => 'shared' ] === end( $GLOBALS['plugin_requests'] )[1]['body'], 'The host sends the selected source and slug, not a package URL' );

$requests_before_check = count( $GLOBALS['plugin_requests'] );
$GLOBALS['inventory_response'] = [ 'status' => 200, 'body' => [ 'plugins' => [ $shared ] ] ];
$live = $manage_plugin( [ 'operation' => 'deactivate', 'verify' => '1' ] );
expect_view( $live->success && str_contains( $live->data['message'], 'installed and active' ), 'Verification reports observed state even when it contradicts the requested action' );
expect_view( [ $shared ] === STUH_Plugin::get_telemetry()['site-1']['data']['packages']['plugins'], 'Verification stores the live inventory' );
[ $url, $request ] = end( $GLOBALS['inventory_requests'] );
expect_view( 'https://first.example/wp-json/stu-client/v1/plugins/inventory' === $url && true === $request['sslverify'] && 0 === $request['redirection'] && $requests_before_check === count( $GLOBALS['plugin_requests'] ), 'Verification uses a separate read-only request and never repeats the mutation' );
$GLOBALS['inventory_response']['body']['plugins'] = [ [ 'unexpected' => 'row' ] ];
expect_view( ! $manage_plugin( [ 'operation' => 'uninstall', 'verify' => '1' ] )->success, 'Malformed inventory cannot be mistaken for an uninstall' );
$GLOBALS['inventory_response']['body']['plugins'] = [];
$live = $manage_plugin( [ 'operation' => 'uninstall', 'verify' => '1' ] );
expect_view( $live->success && str_contains( $live->data['message'], 'is not installed' ), 'A valid empty inventory confirms absence' );
$live = $manage_plugin( [ 'operation' => 'uninstall', 'verify' => '1' ] );
expect_view( $live->success && str_contains( $live->data['message'], 'is not installed' ), 'Verification still works after the plugin disappears from the saved inventory' );
$GLOBALS['options'][ STUH_OPTION_TELEMETRY ]['site-1']['data']['packages']['plugins'] = [ $shared ];

$GLOBALS['options'][ STUH_OPTION_TELEMETRY ]['site-1']['data']['packages']['plugins'][] = [
	'file' => 'different.php', 'name' => $shared['name'], 'active' => false,
];
$before = STUH_Plugin::get_telemetry();
$requests = count( $GLOBALS['plugin_requests'] );
$policy_fields = [ 'plugin_file' => $shared['file'], 'plugin_policy' => 'recommended' ];
$redirect = post_view_action( 'save_plugin_policy', $policy_fields );
parse_str( parse_url( $redirect, PHP_URL_QUERY ), $query );
$xpath = view_xpath( $render_plugins( $query ) );
expect_view( $query['stuh_plugin'] === $shared['file'] && 1 === $xpath->query( '//select[@name="plugin_policy"]/option[@selected and text()="Recommended"]' )->length, 'Saved policy returns to the plugin details and shows the selected state' );
$xpath = view_xpath( $render_plugins() );
expect_view( 1 === $xpath->query( '//tr[th//a[contains(@href,"stuh_plugin=shared%2Fshared.php")]]/td[text()="Recommended"]' )->length && 1 === $xpath->query( '//tr[th//a[contains(@href,"stuh_plugin=different.php")]]/td[text()="Needs Review"]' )->length, 'Policies appear in the inventory and are keyed by file, not shared display names' );
$saved_policies = get_option( STUH_OPTION_PLUGIN_POLICIES );
$GLOBALS['options'][ STUH_OPTION_PLUGIN_POLICIES ] += [
	'require.php' => 'required', 'approve.php' => 'approved', 'retire.php' => 'phase_out', 'deny.php' => 'not_allowed',
];
$policy_order = [ 'Required', 'Recommended', 'Approved', 'Needs Review', 'Phase Out', 'Not Allowed' ];
foreach ( [ 'asc' => $policy_order, 'desc' => array_reverse( $policy_order ) ] as $order => $expected ) {
	$sorted = view_xpath( $render_plugins( [ 'orderby' => 'policy', 'order' => $order ] ) );
	$actual = [];
	foreach ( $sorted->query( '//tbody/tr/td[last()]' ) as $cell ) {
		$actual[] = $cell->textContent;
	}
	expect_view( $expected === $actual, 'Policy sorting follows the policy priority in both directions' );
}
$GLOBALS['options'][ STUH_OPTION_PLUGIN_POLICIES ] = $saved_policies;
$original_inventory = $GLOBALS['options'][ STUH_OPTION_TELEMETRY ]['site-1']['data']['packages']['plugins'];
$GLOBALS['options'][ STUH_OPTION_TELEMETRY ]['site-1']['data']['packages']['plugins'] = [
	[ 'file' => 'switch-media-library/switch-media-library.php', 'name' => 'Media Library' ],
	[ 'file' => 'akismet/akismet.php', 'name' => 'Akismet', 'source' => [ 'type' => 'wordpress-org', 'slug' => 'akismet' ] ],
	[ 'file' => 'other.php', 'name' => 'Other' ],
];
$icons = view_xpath( $render_plugins() );
expect_view( 1 === $icons->query( '//img[contains(@src,"img/icon/media-library.png") and @alt=""]' )->length, 'Managed plugins use their bundled catalogue icon' );
expect_view( 1 === $icons->query( '//img[@data-stuh-wp-plugin-icon="akismet" and @alt=""]' )->length, 'WordPress.org plugins use their reported slug for icon discovery' );
expect_view( 1 === $icons->query( '//th[strong/a[text()="Other"] and .//span[contains(@class,"dashicons-admin-plugins")] and not(.//img)]' )->length, 'Plugins without known artwork use a generic icon' );
$GLOBALS['options'][ STUH_OPTION_TELEMETRY ]['site-1']['data']['packages']['plugins'] = $original_inventory;
expect_view( $before === STUH_Plugin::get_telemetry() && $requests === count( $GLOBALS['plugin_requests'] ), 'Saving a policy changes no installations or telemetry' );
foreach ( [
	[ [ '_wpnonce' => 'invalid' ], 'Invalid nonce' ],
	[ [ 'plugin_policy' => 'made_up' ], 'Select a plugin and a valid policy state.' ],
	[ [ 'plugin_file' => 'unknown.php' ], 'This plugin could not be found in the reported inventories.' ],
] as [ $fields, $message ] ) {
	try {
		post_view_action( 'save_plugin_policy', $fields + $policy_fields );
		throw new LogicException( 'Invalid policy write was accepted' );
	} catch ( RuntimeException $error ) {
		expect_view( $message === $error->getMessage() && [ $shared['file'] => 'recommended' ] === get_option( STUH_OPTION_PLUGIN_POLICIES ), 'Invalid policy writes do not alter saved state' );
	} finally {
		$_POST = [];
	}
}

$redirect = post_view_action( 'save_plugin_policy', [ 'plugin_policy' => 'needs_review' ] + $policy_fields );
expect_view( str_contains( $redirect, 'stuh_plugin=' ) && [] === get_option( STUH_OPTION_PLUGIN_POLICIES ), 'Resetting a reported plugin keeps the user on its details and clears its policy' );
post_view_action( 'save_plugin_policy', [ 'plugin_policy' => 'not_allowed' ] + $policy_fields );
$GLOBALS['options'][ STUH_OPTION_TELEMETRY ] = [];
$xpath = view_xpath( $render_plugins() );
expect_view( 1 === $xpath->query( '//tr[th//a[text()="shared" and contains(@href,"stuh_plugin=shared%2Fshared.php")] and td[text()="Not Allowed"]]/td[1][text()="0"]' )->length, 'Classified plugins with no reports stay visible without showing their file paths' );
$redirect = post_view_action( 'save_plugin_policy', [ 'plugin_policy' => 'needs_review' ] + $policy_fields );
expect_view( ! str_contains( $redirect, 'stuh_plugin=' ) && str_contains( $render_plugins(), 'No client plugins reported yet.' ), 'Resetting a policy-only entry returns to the inventory and removes the entry' );
echo "Client details regression checks passed.\n";
