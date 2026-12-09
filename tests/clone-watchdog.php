<?php
/** Isolated regression checks: php tests/clone-watchdog.php [progress|chunks|watchdog|race] */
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
try {
	$db = reset_clone();
	if ('all' === $case || 'progress' === $case) {
		$db = reset_clone();
		check_clone(!is_wp_error($host->rest_report_clone_job_progress(clone_request())), 'Repeated same-stage same-second progress must be accepted');
		foreach (['failed','ready','expired','pending'] as $status) {
			$db->job['status'] = $status;
			check_clone(is_wp_error($host->rest_report_clone_job_progress(clone_request())), 'Nonclaimed job must reject progress');
		}
		$db->job['status'] = 'claimed'; $db->job['client_id'] = 'other-client';
		check_clone(is_wp_error($host->rest_report_clone_job_progress(clone_request())), 'Foreign job must reject progress');
		$db->job['client_id'] = 'client-one'; $db->fail_update = true;
		check_clone(is_wp_error($host->rest_report_clone_job_progress(clone_request())), 'Database failure is not idempotent success');
		$db->fail_update = false;
		foreach (['', 'wrong-key'] as $key) {
			$request = clone_request(); $request->headers['X-STU-Key'] = $key; $before = $db->job;
			check_clone(is_wp_error($host->rest_report_clone_job_progress($request)) && $before === $db->job, 'Missing/invalid client credentials cannot refresh progress');
			check_clone(is_wp_error($host->rest_upload_clone_artifact_part($request)) && $before === $db->job, 'Missing/invalid client credentials cannot upload chunks');
		}
		$request = clone_request(); $request['job_id'] = 'stuh_clone_' . str_repeat('b',32);
		check_clone(is_wp_error($host->rest_report_clone_job_progress($request)), 'Missing job must not be accepted as idempotent progress');
	}
	if ('all' === $case || 'chunks' === $case) {
		$db = reset_clone();
		foreach (['rest_upload_clone_artifact_part','rest_upload_clone_theme_artifact_part','rest_upload_clone_parent_theme_artifact_part'] as $method) {
			foreach (['uploaded','already_uploaded'] as $expected) {
				$db->job['updated_at'] = gmdate('Y-m-d H:i:s',time()-601);
				$result = $host->$method(clone_request());
				check_clone(!is_wp_error($result) && $expected === $result['status'], 'Chunk upload/retry succeeds');
				check_clone($GLOBALS['now'] === $db->job['updated_at'], 'Accepted artifact chunk/retry must refresh heartbeat');
				check_clone('claimed' === STUH_Plugin::get_clone_job_for_user($db->job['id'],7)['status'], 'Active upload must survive watchdog');
				$retry = $host->$method(clone_request());
				check_clone(!is_wp_error($retry) && 'already_uploaded' === $retry['status'], 'Same-second chunk retry must be accepted');
			}
		}
		$db->job['status'] = 'failed'; $before = $db->job;
		check_clone(is_wp_error($host->rest_upload_clone_artifact_part(clone_request())) && $before === $db->job, 'Terminal job cannot be resurrected');
		$db->job['status'] = 'claimed'; $db->job['client_id'] = 'other-client'; $before = $db->job;
		check_clone(is_wp_error($host->rest_upload_clone_artifact_part(clone_request())) && $before === $db->job, 'Foreign chunk cannot refresh heartbeat');
		$db->job['client_id'] = 'client-one';
		$bad = clone_request(); $bad->body = 'bad checksum'; $before = $db->job;
		check_clone(is_wp_error($host->rest_upload_clone_artifact_part($bad)) && $before === $db->job, 'Invalid chunk cannot refresh heartbeat');
		$db->before_update = function($db) { $db->job['status'] = 'failed'; };
		check_clone(is_wp_error($host->rest_upload_clone_artifact_part(clone_request())) && 'failed' === $db->job['status'], 'Concurrent failure cannot be acknowledged as accepted upload');
	}
	if ('all' === $case || 'watchdog' === $case) {
		$db = reset_clone();
		$db->job['updated_at'] = gmdate('Y-m-d H:i:s',time()-601); $last = $db->job['updated_at'];
		$log = STUH_CLONE_ARTIFACT_DIR . '/watchdog.log'; wp_mkdir_p(STUH_CLONE_ARTIFACT_DIR); ini_set('error_log',$log);
		$result = STUH_Plugin::get_clone_job_for_user($db->job['id'],7);
		check_clone('failed' === $result['status'] && str_contains($result['failure_message'],'exporting') && str_contains(strtolower($result['failure_message']),'heartbeat'), 'Watchdog message must describe last known stage and missing heartbeat');
		check_clone(str_contains(strtolower($result['failure_message']),'does not confirm'), 'Missing heartbeat must not be presented as confirmed crash');
		$text = file_exists($log) ? file_get_contents($log) : '';
		check_clone(str_contains($text,'client_progress_timeout') && str_contains($text,'exporting') && str_contains($text,$last) && !str_contains($text,'private-test-key'), 'Structured watchdog diagnostic includes stage/timestamp, not secrets');
		preg_match('/\[STUH clone watchdog\] (\{[^\n]+\})/', $text, $match);
		$diagnostic = json_decode($match[1] ?? '', true);
		check_clone(is_array($diagnostic) && 'failed' === ($diagnostic['decision'] ?? null) && $last === $diagnostic['last_heartbeat_at'] && 600 === $diagnostic['timeout_seconds'], 'Watchdog diagnostic must be machine-readable with explicit decision');
		check_clone(1 === count($db->events), 'Exactly one watchdog audit event');
		STUH_Plugin::get_clone_job_for_user($db->job['id'],7);
		check_clone(1 === count($db->events), 'Terminal polls must not repeat watchdog event');
	}
	if ('all' === $case || 'race' === $case) {
		$db = reset_clone();
		foreach (['heartbeat','ready'] as $race) {
			$db = reset_clone(); $db->job['updated_at'] = gmdate('Y-m-d H:i:s',time()-601);
			$db->before_update = function($db) use ($race) { $db->job['updated_at'] = $GLOBALS['now']; if ('ready' === $race) { $db->job['status'] = 'ready'; } };
			$result = STUH_Plugin::get_clone_job_for_user($db->job['id'],7);
			check_clone(('ready' === $race ? 'ready' : 'claimed') === $result['status'] && array_intersect_key($result, $db->job) === $db->job && !$db->events, 'Watchdog must not overwrite/return stale failure after concurrent activity');
		}
		$db = reset_clone(); $db->job['updated_at'] = gmdate('Y-m-d H:i:s',time()-601);
		check_clone(false === STUH_Plugin::get_clone_job_for_user($db->job['id'],99) && !$db->events && 'claimed' === $db->job['status'], 'Foreign requester cannot trigger watchdog');
	}
	echo "Clone watchdog {$case}: passed\n";
} finally {
	foreach (glob(STUH_CLONE_ARTIFACT_DIR . '/*') ?: [] as $file) { unlink($file); }
	if (is_dir(STUH_CLONE_ARTIFACT_DIR)) { rmdir(STUH_CLONE_ARTIFACT_DIR); }
}
