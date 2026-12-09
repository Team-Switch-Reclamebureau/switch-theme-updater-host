<?php
/** Isolated regression checks: php tests/clone-progress.php [transport|validation|status] */
define( 'ABSPATH', __DIR__ . '/' );
define( 'MINUTE_IN_SECONDS', 60 );
define( 'ARRAY_A', 'ARRAY_A' );
define( 'STUH_CLONE_ARTIFACT_DIR', sys_get_temp_dir() . '/stuh-watchdog-' . uniqid() );
class WP_Error {
	public function __construct( public $code, public $message, public $data = [] ) {}
	public function get_error_code() { return $this->code; }
}
class WP_REST_Request implements ArrayAccess {
	public $params = [], $headers = [], $body = '';
	public function get_param( $name ) { return $this->params[$name] ?? null; }
	public function has_param( $name ) { return array_key_exists($name, $this->params); }
	public function get_header( $name ) { return $this->headers[$name] ?? ''; }
	public function get_body() { return $this->body; }
	public function offsetExists( mixed $key ): bool { return isset($this->params[$key]); }
	public function offsetGet( mixed $key ): mixed { return $this->get_param($key); }
	public function offsetSet( mixed $key, mixed $value ): void { $this->params[$key] = $value; }
	public function offsetUnset( mixed $key ): void { unset($this->params[$key]); }
}
function add_action( ...$args ) {}
function add_filter( ...$args ) {}
function register_activation_hook( ...$args ) {}
function plugin_basename( $file ) { return basename($file); }
function get_option( $name, $default = [] ) { return $GLOBALS['options'][$name] ?? $default; }
function is_wp_error( $value ) { return $value instanceof WP_Error; }
function rest_ensure_response( $value ) { return $value; }
function wp_json_encode( $value ) { return json_encode($value); }
function sanitize_key( $value ) { return preg_replace('/[^a-z0-9_-]/', '', strtolower($value)); }
function sanitize_text_field( $value ) { return trim(strip_tags($value)); }
function wp_check_password( $key, $hash ) { $GLOBALS['auth_checks'] = ($GLOBALS['auth_checks'] ?? 0) + 1; return $hash === 'hashed-' . $key; }
function current_time( ...$args ) { return $GLOBALS['now']; }
function __( $value, $domain = '' ) { return $value; }
function absint( $value ) { return abs((int)$value); }
function wp_mkdir_p( $path ) { return is_dir($path) || mkdir($path, 0700, true); }
function trailingslashit( $path ) { return rtrim($path, '/') . '/'; }

/** Model wpdb's changed-row semantics, conditional writes and interleaving. */
class Watchdog_DB {
	public $prefix = 'wp_', $job, $events = [], $before_update, $fail_update = false, $queries = [];
	public function prepare( $query, ...$args ) {
		foreach ($args as $arg) { $query = preg_replace('/%[sd]/', "'" . addslashes((string)$arg) . "'", $query, 1); }
		return $query;
	}
	private function matches( $where ) {
		foreach ($where as $key => $value) { if ((string)($this->job[$key] ?? '') !== (string)$value) { return false; } }
		return true;
	}
	public function get_row( $query, $format = null ) {
		preg_match_all("/(?:WHERE|AND) ([a-z_]+) = '([^']*)'/", $query, $matches, PREG_SET_ORDER);
		$where = []; foreach ($matches as $match) { $where[$match[1]] = stripslashes($match[2]); }
		return $this->matches($where) ? $this->job : null;
	}
	public function get_var( $query ) {
		$this->queries[] = $query;
		if (str_contains($query, 'clone_events')) {
			foreach (array_reverse($this->events) as $event) {
				if (str_contains($query, "job_id = '" . $event['job_id'] . "'") && 'progress' === $event['event']) { return $event['event_data']; }
			}
			return null;
		}
		$row = $this->get_row($query); preg_match('/SELECT ([a-z_]+)/', $query, $match);
		return $row[$match[1]] ?? null;
	}
	public function update( $table, $data, $where, ...$args ) {
		if ($this->before_update) { $callback = $this->before_update; $this->before_update = null; $callback($this); }
		if ($this->fail_update) { return false; }
		if (!$this->matches($where)) { return 0; }
		$next = array_merge($this->job, $data);
		$changed = $next !== $this->job; $this->job = $next;
		return $changed ? 1 : 0;
	}
	public function insert( $table, $data, ...$args ) { $this->events[] = $data; return 1; }
}
require dirname(__DIR__) . '/switch-theme-updater-host.php';
function check_clone( $condition, $message ) { if (!$condition) { throw new RuntimeException($message); } }
function reset_clone() {
	$GLOBALS['now'] = gmdate('Y-m-d H:i:s');
	$db = new Watchdog_DB();
	$db->job = ['id' => 'stuh_clone_' . str_repeat('a',32), 'client_id' => 'client-one', 'requested_by' => 7, 'status' => 'claimed', 'stage' => 'exporting', 'updated_at' => $GLOBALS['now'], 'failure_message' => null];
	$GLOBALS['wpdb'] = $db;
	return $db;
}
function clone_request() {
	$request = new WP_REST_Request();
	$request->params = ['job_id' => $GLOBALS['wpdb']->job['id'], 'stage' => 'exporting', 'part' => 0];
	$request->headers = ['X-STU-Key' => 'private-test-key', 'X-STU-Chunk-SHA256' => hash('sha256','test artifact')];
	$request->body = 'test artifact'; return $request;
}
$GLOBALS['options'][STUH_OPTION_CLIENTS] = [['id' => 'client-one', 'enabled' => true, 'api_key_hash' => 'hashed-private-test-key', 'last_seen' => time()]];
$host = new STUH_Plugin();
$case = $argv[1] ?? 'all';
if ('all' === $case || 'transport' === $case) {
    $db = reset_clone(); $request = clone_request();
    $progress = ['tables_total' => 3, 'tables_completed' => 1, 'table_rows_scanned' => 10, 'table_rows_exported' => 8, 'rows_scanned' => 20, 'rows_exported' => 17, 'export_bytes' => 4096, 'current_table' => 'wp_2$posts', 'worker_run_id' => str_repeat('a',32), 'worker_started_at' => '2026-12-09T12:30:01Z'];
    $request['progress'] = $progress;
    check_clone(!is_wp_error($host->rest_report_clone_job_progress($request)), 'Valid metrics heartbeat accepted');
    $event = json_decode($db->events[0]['event_data'],true);
    check_clone(['stage' => 'exporting', 'progress' => $progress] === $event, 'Progress must persist the exact normalized allowlist map alongside its stage');
}
if ('all' === $case || 'validation' === $case) {
    // Unknown keys are rejected, never copied into the audit log.
    $invalid = [null, true, 12, 1.5, 'metrics', ['rows_scanned' => true], ['rows_scanned' => 1.0], ['rows_scanned' => -1], ['rows_scanned' => '42'], ['rows_scanned' => min(PHP_INT_MAX,9007199254740991) + 1], ['rows_scanned' => INF], ['secret' => str_repeat('x',10000)], range(0,10), ['current_table' => ''], ['current_table' => str_repeat('x',192)], ['current_table' => 'wp_posts;DROP'], ['current_table' => "wp_posts\n"], ['current_table' => 'wp_é'], ['current_table' => []], ['worker_run_id' => str_repeat('A',32)], ['worker_run_id' => str_repeat('a',33)], ['worker_run_id' => 42], ['worker_started_at' => '2026-02-30T12:30:01Z'], ['worker_started_at' => '2026-12-09T12:30:01+00:00'], ['worker_started_at' => "2026-12-09T12:30:01Z\n"], ['worker_started_at' => []], ['tables_total' => 2, 'tables_completed' => 3]];
    foreach (['tables_total','tables_completed','table_rows_scanned','table_rows_exported','rows_scanned','rows_exported','export_bytes'] as $key) {
        foreach ([false, -1, 0.1, '1', []] as $value) { $invalid[] = [$key => $value]; }
    }
    foreach ($invalid as $payload) {
        $db = reset_clone(); $before = $db->job; $request = clone_request(); $request['progress'] = $payload;
        $GLOBALS['auth_checks'] = 0;
        $response = $host->rest_report_clone_job_progress($request);
        check_clone(0 === $GLOBALS['auth_checks'], 'Reject malformed progress before authentication can record client activity');
        $permission = $host->rest_clone_client_permission($request);
        check_clone(is_wp_error($permission) && 0 === $GLOBALS['auth_checks'], 'REST permission also validates before client activity writes');
        check_clone(is_wp_error($response) && 400 === $response->data['status'], 'Invalid progress rejected: ' . json_encode($payload));
        check_clone($db->job === $before && !$db->events, 'Invalid progress must not update heartbeat or audit log');
    }
    foreach ([[], ['rows_scanned' => 0], ['tables_total' => 0, 'tables_completed' => 0], ['export_bytes' => min(PHP_INT_MAX,9007199254740991)], ['current_table' => str_repeat('x',191)], ['worker_started_at' => '2024-02-29T00:00:00Z']] as $payload) {
        $db = reset_clone(); $request = clone_request(); $request['progress'] = $payload;
        check_clone(!is_wp_error($host->rest_report_clone_job_progress($request)), 'Valid boundary metrics accepted');
    }
    $db = reset_clone();
    check_clone(!is_wp_error($host->rest_report_clone_job_progress(clone_request())), 'Absent progress remains compatible');
    check_clone(['stage' => 'exporting'] === json_decode($db->events[0]['event_data'],true), 'Old clients store stage only');
}
if ('all' === $case || 'status' === $case) {
    $db = reset_clone(); $request = clone_request(); $request['progress'] = ['rows_scanned' => 42, 'current_table' => 'wp_posts'];
    $host->rest_report_clone_job_progress($request);
    // Later unrelated job and event must never leak or replace the exact job's metrics.
    $db->events[] = ['job_id' => 'other-job', 'event' => 'progress', 'event_data' => json_encode(['stage' => 'exporting', 'progress' => ['current_table' => 'secret_table']])];
    $db->events[] = ['job_id' => $db->job['id'], 'event' => 'claimed', 'event_data' => '{}'];
    $db->queries = [];
    $result = STUH_Plugin::get_clone_job_for_user($db->job['id'],7);
    check_clone($request['progress'] === ($result['progress'] ?? null), 'Authorized status returns latest progress map');
    check_clone(1 === count($db->queries) && str_contains($db->queries[0], "WHERE job_id = '" . $db->job['id'] . "'") && str_contains($db->queries[0], "event = 'progress'") && str_contains($db->queries[0], 'ORDER BY id DESC LIMIT 1'), 'Single exact-job latest-event query');
    $db->queries = [];
    check_clone(false === STUH_Plugin::get_clone_job_for_user($db->job['id'],99) && !$db->queries, 'Ownership checked before event access');
    check_clone(false === STUH_Plugin::get_clone_job_for_user('missing',7) && !$db->queries, 'Missing jobs do not query progress');
    $host->rest_report_clone_job_progress(clone_request());
    check_clone(!array_key_exists('progress',STUH_Plugin::get_clone_job_for_user($db->job['id'],7)), 'Latest stage-only heartbeat clears older metrics');
    $host->rest_report_clone_job_progress($request);
    $db->job['stage'] = 'uploading_database';
    check_clone(!array_key_exists('progress',STUH_Plugin::get_clone_job_for_user($db->job['id'],7)), 'Stage mismatch never returns old export metrics');
    $db->job['stage'] = 'exporting';
    foreach (['bad json', '{}', json_encode(['stage' => 'exporting', 'progress' => ['password' => 'secret']]), json_encode(['stage' => 'exporting', 'progress' => ['rows_scanned' => true]]), str_repeat('x',4097)] as $data) {
        $db->events[] = ['job_id' => $db->job['id'], 'event' => 'progress', 'event_data' => $data];
        check_clone(!array_key_exists('progress',STUH_Plugin::get_clone_job_for_user($db->job['id'],7)), 'Malformed latest event is ignored, not replaced with older data');
    }
    $request['progress'] = ['rows_scanned' => 45];
    $host->rest_report_clone_job_progress($request);
    check_clone(['rows_scanned' => 45] === STUH_Plugin::get_clone_job_for_user($db->job['id'],7)['progress'], 'Replacement snapshot clears omitted current_table');
}
echo "Clone progress {$case}: passed\n";
