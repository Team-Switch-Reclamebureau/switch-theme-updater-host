<?php
/** Isolated regression checks: php tests/clone-watchdog.php [retry|terminal|database|boundaries] */
define( 'ABSPATH', __DIR__ . '/' );
define( 'MINUTE_IN_SECONDS', 60 );
define( 'ARRAY_A', 'ARRAY_A' );
define( 'STUH_CLONE_ARTIFACT_DIR', sys_get_temp_dir() . '/stuh-failure-' . uniqid() );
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
function wp_check_password( $key, $hash ) { return $hash === 'hashed-' . $key; }
function current_time( ...$args ) { return $GLOBALS['now']; }
function __( $value, $domain = '' ) { return $value; }
function absint( $value ) { return abs((int)$value); }
function wp_mkdir_p( $path ) { return is_dir($path) || mkdir($path, 0700, true); }
function trailingslashit( $path ) { return rtrim($path, '/') . '/'; }

/** Model wpdb's changed-row semantics, conditional writes and interleaving. */
class Watchdog_DB {
	public $prefix = 'wp_', $job, $events = [], $before_update, $fail_update = false;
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
function failure_request() {
    $req = clone_request(); $req['message'] = 'Export stopped locally'; return $req;
}
function part_fixture($db) {
    wp_mkdir_p(STUH_CLONE_ARTIFACT_DIR);
    $path = STUH_CLONE_ARTIFACT_DIR . '/' . $db->job['id'] . '.0.part';
    file_put_contents($path, 'partial artifact'); return $path;
}
try {
    if ('all' === $case || 'retry' === $case) {
        $db = reset_clone(); $part = part_fixture($db);
        $result = $host->rest_fail_clone_job(failure_request());
        check_clone(['job_id' => $db->job['id'], 'status' => 'failed'] === $result, 'Claimed job failure accepted');
        check_clone('failed' === $db->job['status'] && 'Export stopped locally' === $db->job['failure_message'], 'Failure persisted');
        check_clone(!file_exists($part) && 1 === count($db->events), 'First failure cleans parts and records one event');
        $before = $db->job; $events = $db->events; $part = part_fixture($db);
        $GLOBALS['now'] = '2099-01-01 00:00:00';
        $request = failure_request(); $request['message'] = 'Different retry message';
        $result = $host->rest_fail_clone_job($request);
        check_clone(['job_id' => $db->job['id'], 'status' => 'failed'] === $result, 'Duplicate failure must acknowledge persisted failed state');
        check_clone($before === $db->job && $events === $db->events && file_exists($part), 'Retry preserves original message/timestamp and does not repeat cleanup or audit');
    }
    if ('all' === $case || 'terminal' === $case) {
        foreach (['failed', 'ready', 'expired', 'cancelled'] as $status) {
            foreach ([false, true] as $race) {
                $db = reset_clone(); $part = part_fixture($db);
                $terminal = array_merge($db->job, ['status' => $status, 'updated_at' => '2026-01-01 00:00:00', 'failure_message' => 'Original terminal reason']);
                if ($race) { $db->before_update = function($db) use ($terminal) { $db->job = $terminal; }; }
                else { $db->job = $terminal; }
                $result = $host->rest_fail_clone_job(failure_request());
                check_clone(['job_id' => $db->job['id'], 'status' => $status] === $result, 'Acknowledge authoritative terminal state: ' . $status . ($race ? ' concurrent' : ' existing'));
                check_clone($terminal === $db->job && !$db->events && file_exists($part), 'Never overwrite terminal state, repeat cleanup or audit');
            }
        }
    }
    if ('all' === $case || 'database' === $case) {
        $db = reset_clone(); $before = $db->job; $part = part_fixture($db); $db->fail_update = true;
        $result = $host->rest_fail_clone_job(failure_request());
        check_clone(is_wp_error($result) && 500 === $result->data['status'], 'Actual database write failure must return retryable 500');
        check_clone($before === $db->job && !$db->events && file_exists($part), 'DB failure must not pretend success or clean artifacts');
        foreach (['failed', 'ready', 'expired', 'cancelled'] as $status) {
            $db = reset_clone(); $part = part_fixture($db); $db->fail_update = true;
            $db->before_update = function($db) use ($status) { $db->job['status'] = $status; };
            $result = $host->rest_fail_clone_job(failure_request());
            check_clone(['job_id' => $db->job['id'], 'status' => $status] === $result && !$db->events && file_exists($part), 'DB error may acknowledge only independently persisted owned terminal state');
        }
        $db = reset_clone(); $db->fail_update = true;
        $db->before_update = function($db) { $db->job['client_id'] = 'other-client'; $db->job['status'] = 'ready'; };
        $result = $host->rest_fail_clone_job(failure_request());
        check_clone(is_wp_error($result) && 500 === $result->data['status'], 'Foreign terminal state cannot mask database error');
    }
    if ('all' === $case || 'boundaries' === $case) {
        $GLOBALS['options'][STUH_OPTION_SETTINGS] = ['allow_unverified' => true];
        $_SERVER['REMOTE_ADDR'] = '127.0.0.1';
        $GLOBALS['options'][STUH_OPTION_CLIENTS][0]['ip'] = '127.0.0.1';
        foreach (['claimed', 'failed', 'ready', 'expired', 'cancelled', 'pending'] as $status) {
            foreach (['', 'wrong-key'] as $key) {
                $db = reset_clone(); $db->job['status'] = $status; $before = $db->job;
                $request = failure_request(); $request->headers['X-STU-Key'] = $key;
                $result = $host->rest_fail_clone_job($request);
                check_clone(is_wp_error($result) && ('' === $key ? 401 : 403) === $result->data['status'], 'Failure endpoint always requires valid client key');
                check_clone($before === $db->job && !$db->events, 'Rejected authentication has no job effects');
            }
            foreach ([false, true] as $race) {
                $db = reset_clone(); $db->job['status'] = $status;
                if ($race) { $db->before_update = function($db) { $db->job['client_id'] = 'other-client'; }; }
                else { $db->job['client_id'] = 'other-client'; }
                $part = part_fixture($db); $result = $host->rest_fail_clone_job(failure_request());
                check_clone(is_wp_error($result) && 409 === $result->data['status'] && 'clone_job_unavailable' === $result->code, 'Foreign job always gets generic conflict');
                check_clone(['status' => 409] === $result->data && $status === $db->job['status'] && !$db->events && file_exists($part), 'Never leak foreign terminal status, audit or clean up');
            }
        }
        $db = reset_clone(); $request = failure_request(); $request['job_id'] = 'stuh_clone_' . str_repeat('b',32); $before = $db->job;
        $result = $host->rest_fail_clone_job($request);
        check_clone(is_wp_error($result) && 409 === $result->data['status'] && $before === $db->job && !$db->events, 'Unknown exact job is generic conflict');
        $db = reset_clone(); $db->job['status'] = 'pending'; $before = $db->job;
        $result = $host->rest_fail_clone_job(failure_request());
        check_clone(is_wp_error($result) && 409 === $result->data['status'] && $before === $db->job && !$db->events, 'Pending job cannot be failed by unclaimed client');
        foreach (['', '   ', '<b></b>'] as $message) {
            $db = reset_clone(); $request = failure_request(); $request['message'] = $message; $before = $db->job;
            $result = $host->rest_fail_clone_job($request);
            check_clone(is_wp_error($result) && 400 === $result->data['status'] && $before === $db->job && !$db->events, 'Empty sanitized failure rejected');
        }
        $db = reset_clone(); $request = failure_request(); $request['message'] = '<b>' . str_repeat('x', 550) . '</b>';
        $host->rest_fail_clone_job($request);
        check_clone(str_repeat('x', 500) === $db->job['failure_message'] && ['message' => str_repeat('x', 500)] === json_decode($db->events[0]['event_data'],true), 'Failure message remains sanitized and capped at existing 500-byte limit');
        check_clone(is_wp_error($host->rest_report_clone_job_progress(clone_request())), 'Failure acknowledgement does not reopen progress');
        check_clone(is_wp_error($host->rest_upload_clone_artifact_part(clone_request())), 'Failure acknowledgement does not reopen uploads');
    }
    echo "Clone failure {$case}: passed\n";
} finally {
    foreach (glob(STUH_CLONE_ARTIFACT_DIR . '/*') ?: [] as $file) { unlink($file); }
    if (is_dir(STUH_CLONE_ARTIFACT_DIR)) { rmdir(STUH_CLONE_ARTIFACT_DIR); }
}
