<?php
/** Isolated authentication cost/security regression: php tests/auth-cache.php */
define('ABSPATH', __DIR__ . '/');
define('STUH_CLONE_ARTIFACT_DIR', sys_get_temp_dir() . '/stuh-auth-unused');
class WP_Error {
    public function __construct(public $code, public $message, public $data = []) {}
}
class WP_REST_Request {
    public $headers = [], $params = [];
    public function get_header($key) { return $this->headers[$key] ?? ''; }
    public function has_param($key) { return array_key_exists($key, $this->params); }
    public function get_param($key) { return $this->params[$key] ?? null; }
}
function add_action(...$args) {}
function add_filter(...$args) {}
function register_activation_hook(...$args) {}
function plugin_basename($file) { return basename($file); }
function trailingslashit($path) { return rtrim($path, '/') . '/'; }
function get_option($key, $default = []) { return $GLOBALS['options'][$key] ?? $default; }
function wp_salt($scheme) { return $GLOBALS['salt'] ?? 'isolated-test-only-salt'; }
function get_transient($key) { return $GLOBALS['transients'][$key] ?? false; }
function set_transient($key, $value, $ttl) { $GLOBALS['transients'][$key] = $value; $GLOBALS['ttls'][] = $ttl; }
function wp_check_password($key, $hash) { ++$GLOBALS['checks']; return password_verify($key, $hash); }
function sanitize_text_field($value) { return trim(strip_tags($value)); }
function esc_url_raw($value) { return $value; }
function wp_parse_url($value) { return parse_url($value); }
function is_wp_error($value) { return $value instanceof WP_Error; }
function __($value, $domain = '') { return $value; }
require dirname(__DIR__) . '/switch-theme-updater-host.php';
function check_auth($condition, $message) { if (!$condition) { throw new RuntimeException($message); } }
function registry($records) { $GLOBALS['options'][STUH_OPTION_CLIENTS] = $records; }
function fixture() {
    $records = [];
    for ($i = 0; $i < 25; ++$i) {
        $records[] = ['id' => 'client-' . $i, 'enabled' => true, 'api_key' => 'deliberately-stale-plaintext',
            'api_key_hash' => password_hash('fixture-key-' . $i, PASSWORD_BCRYPT, ['cost' => 4]),
            'site_urls' => ['https://site-' . $i . '.invalid', 'https://alias-' . $i . '.invalid'], 'last_seen' => time()];
    }
    return $records;
}
function auth($key, $site, $id) {
    $GLOBALS['checks'] = 0;
    $result = STUH_Plugin::authenticate_client($key, $site);
    check_auth($id === ($result['id'] ?? false), 'Authentication outcome mismatch');
    return $GLOBALS['checks'];
}
$records = fixture(); registry($records);
check_auth(25 === auth('fixture-key-24', 'https://site-24.invalid', 'client-24'), 'Cold last-client lookup retains strict ordered scan');
check_auth(1 === auth('fixture-key-24', 'https://site-24.invalid', 'client-24'), 'Warm last-client authentication must check exactly one stored bcrypt hash');
echo "Authentication warm lookup bcrypt budget: passed\n";

// First/middle/last, aliases, normalized URLs, and stale plaintext never affect hash authority.
foreach ([0, 12, 24] as $i) {
    $GLOBALS['transients'] = []; registry($records);
    check_auth($i + 1 === auth('fixture-key-' . $i, 'https://site-' . $i . '.invalid', 'client-' . $i), 'Exact cold scan budget');
    check_auth(1 === auth('fixture-key-' . $i, 'HTTPS://SITE-' . $i . '.INVALID/', 'client-' . $i), 'Normalized warm URL checks bcrypt once');
    auth('fixture-key-' . $i, 'https://alias-' . $i . '.invalid', 'client-' . $i);
    check_auth(1 === auth('fixture-key-' . $i, 'https://alias-' . $i . '.invalid', 'client-' . $i), 'Alias cache budget');
}
$before = $GLOBALS['transients'];
auth('invalid-key', 'https://site-24.invalid', false);
auth('deliberately-stale-plaintext', 'https://site-24.invalid', false);
auth('fixture-key-24', 'https://wrong.invalid', false);
auth('', 'https://site-24.invalid', false);
check_auth($before === $GLOBALS['transients'], 'Failures never populate positive cache');

// Mutate the CURRENT registry without clearing existing hints.
foreach (['rotate', 'disable', 'delete', 'url', 'id', 'reorder', 'insert-duplicate'] as $change) {
    registry($records); auth('fixture-key-24', 'https://site-24.invalid', 'client-24');
    $next = $records; $expected = false;
    switch ($change) {
        case 'rotate': $next[24]['api_key_hash'] = password_hash('rotated-key', PASSWORD_BCRYPT, ['cost' => 4]); break;
        case 'disable': $next[24]['enabled'] = false; break;
        case 'delete': unset($next[24]); break;
        case 'url': $next[24]['site_urls'] = ['https://changed.invalid']; break;
        case 'id': $next[24]['id'] = 'changed-id'; $expected = 'changed-id'; break;
        case 'reorder': $next = array_reverse($next); $expected = 'client-24'; break;
        case 'insert-duplicate': $duplicate = $next[24]; $duplicate['site_urls'] = ['https://wrong.invalid']; array_unshift($next, $duplicate); break;
    }
    registry($next); auth('fixture-key-24', 'https://site-24.invalid', $expected);
}
registry($records); auth('fixture-key-24', 'https://site-24.invalid', 'client-24');
$next = $records; $next[0]['last_seen'] = time() + 1; $next[0]['telemetry'] = ['changed' => true]; $next[24]['label'] = 'fresh label';
registry($next);
check_auth(1 === auth('fixture-key-24', 'https://site-24.invalid', 'client-24'), 'Non-auth changes keep warm budget');
check_auth('fresh label' === STUH_Plugin::authenticate_client('fixture-key-24', 'https://site-24.invalid')['label'], 'Return current record, never cached capabilities');

// Duplicate matching hashes preserve first-match denial even when a later row has the right URL.
$dupes = [$records[24], $records[24]];
$dupes[0]['id'] = 'first'; $dupes[0]['site_urls'] = ['https://wrong.invalid'];
registry($dupes); auth('fixture-key-24', 'https://site-24.invalid', false);
$dupes = array_reverse($dupes); registry($dupes);
auth('fixture-key-24', 'https://site-24.invalid', 'client-24');
check_auth(1 === auth('fixture-key-24', 'https://site-24.invalid', 'client-24'), 'Duplicate first match warms safely');
$dupes = array_reverse($dupes); registry($dupes);
auth('fixture-key-24', 'https://site-24.invalid', false);
$dupes[0]['enabled'] = false; registry($dupes);
auth('fixture-key-24', 'https://site-24.invalid', 'client-24');

// A tampered pointer to a later identical-key row must not bypass first-match denial.
$GLOBALS['transients'] = []; registry($records);
auth('fixture-key-24', 'https://site-24.invalid', 'client-24');
$cache_key = array_key_first($GLOBALS['transients']); $valid_hint = $GLOBALS['transients'][$cache_key];
foreach ([['index' => 0, 'mac' => $valid_hint['mac']], ['index' => '24', 'mac' => $valid_hint['mac']], ['index' => 24, 'mac' => []], 'garbage', ['index' => 999, 'mac' => 'forged']] as $hint) {
    $GLOBALS['transients'][$cache_key] = $hint;
    check_auth(25 === auth('fixture-key-24', 'https://site-24.invalid', 'client-24'), 'Malformed/forged cache falls back to full ordered scan');
}
// Even with identical hashes, changing the pointer must not select a later identity.
$identical = [$records[24], $records[24]]; $identical[0]['id'] = 'authoritative-first'; $identical[1]['id'] = 'later-duplicate';
registry($identical); $GLOBALS['transients'] = [];
auth('fixture-key-24', 'https://site-24.invalid', 'authoritative-first');
$identity_key = array_key_first($GLOBALS['transients']);
$GLOBALS['transients'][$identity_key]['index'] = 1;
auth('fixture-key-24', 'https://site-24.invalid', 'authoritative-first');

// Copy an otherwise valid hint to a different credential/snapshot key: MAC remains bound to original.
registry([$records[0], $records[24]]); $GLOBALS['transients'] = [];
auth('fixture-key-24', 'https://site-24.invalid', 'client-24'); $later_hint = reset($GLOBALS['transients']);
registry([$records[24], $records[24]]); $GLOBALS['transients'] = [];
auth('fixture-key-24', 'https://site-24.invalid', 'client-24'); $duplicate_key = array_key_first($GLOBALS['transients']);
$GLOBALS['transients'][$duplicate_key] = $later_hint;
check_auth(1 === auth('fixture-key-24', 'https://site-24.invalid', 'client-24'), 'Cross-snapshot pointer rejected; first match retained');

registry($records); $GLOBALS['transients'] = [];
auth('fixture-key-24', 'https://site-24.invalid', 'client-24');
$GLOBALS['salt'] = 'rotated-test-salt';
check_auth(25 === auth('fixture-key-24', 'https://site-24.invalid', 'client-24'), 'Salt rotation invalidates hints');
$GLOBALS['transients'] = [];
check_auth(25 === auth('fixture-key-24', 'https://site-24.invalid', 'client-24'), 'Expiry/eviction falls back to full scan');
foreach ($GLOBALS['ttls'] as $ttl) { check_auth(300 === $ttl, 'Positive hints expire after five minutes, not sliding'); }
foreach ($GLOBALS['transients'] as $key => $value) {
    check_auth(!str_contains(serialize([$key, $value]), 'fixture-key'), 'Persistent hint contains no plaintext credentials');
    check_auth(['index', 'mac'] === array_keys($value), 'Hint stores no cached client capabilities');
}

// Legacy unbound records and single-site registrations keep baseline behavior.
$legacy = $records[24]; unset($legacy['site_urls']); $legacy['site_url'] = 'https://legacy.invalid'; registry([$legacy]);
auth('fixture-key-24', 'https://legacy.invalid', 'client-24'); auth('fixture-key-24', 'https://wrong.invalid', false);
unset($legacy['site_url']); registry([$legacy]);
auth('fixture-key-24', '', 'client-24'); auth('fixture-key-24', '', 'client-24');

// Reuse and mutate the exact REST request after warming the cache.
registry($records); $host = new STUH_Plugin(); $request = new WP_REST_Request();
$request->headers['X-STU-Key'] = 'fixture-key-24';
$_SERVER['HTTP_USER_AGENT'] = 'WordPress/6.8; https://site-24.invalid';
check_auth(true === $host->rest_clone_client_permission($request), 'Warm request authenticates');
$request->params['progress'] = ['rows_scanned' => -1]; $GLOBALS['checks'] = 0;
$error = $host->rest_clone_client_permission($request);
check_auth(is_wp_error($error) && 400 === $error->data['status'] && 0 === $GLOBALS['checks'], 'Malformed mutated progress rejected before cached authentication');
unset($request->params['progress']); $request->headers['X-STU-Key'] = 'invalid-key';
check_auth(is_wp_error($host->rest_clone_client_permission($request)), 'Mutated header cannot reuse success');
$request->headers['X-STU-Key'] = 'fixture-key-24'; $_SERVER['HTTP_USER_AGENT'] = 'WordPress/6.8; https://wrong.invalid';
check_auth(is_wp_error($host->rest_clone_client_permission($request)), 'Mutated URL cannot reuse success');
$_SERVER['HTTP_USER_AGENT'] = 'WordPress/6.8; https://site-24.invalid'; $records[24]['enabled'] = false; registry($records);
check_auth(is_wp_error($host->rest_clone_client_permission($request)), 'Request reuse cannot bypass registry revocation');
echo "Authentication cache security, revocation, tampering and REST mutation: passed\n";
