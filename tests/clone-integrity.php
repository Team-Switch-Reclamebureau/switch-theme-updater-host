<?php
/** Real host route/assembly regressions; disposable private scratch only. */
// Reuse the isolated ownership/auth/wpdb fixture without running its cases.
$argv[1] = 'fixture';
require __DIR__ . '/clone-failure.php';
define('DAY_IN_SECONDS', 86400);
class Artifact_Request extends WP_REST_Request {
    public function get_json_params() { return $this->params; }
}
function artifact_request($bytes) {
    $req = new Artifact_Request();
    $base = clone_request(); $req->params = $base->params; $req->headers = $base->headers;
    $req->body = $bytes;
    $req->headers['X-STU-Chunk-SHA256'] = hash('sha256', $bytes);
    $req['parts'] = 1; $req['sha256'] = hash('sha256', $bytes); return $req;
}
function get_current_user_id() { return 7; }
class Download_Error extends RuntimeException { public function __construct(public $status) { parent::__construct('download response'); } }
function wp_send_json_error($data, $status) { throw new Download_Error($status); }
class Artifact_DB extends Watchdog_DB {
    public function get_col($query) { return [$this->job['id']]; }
}
try {
    $db = reset_clone();
    // Valid gzip envelope, invalid DEFLATE block (reserved BTYPE=3).
    $bad = hex2bin('1f8b0800000000000003070000000000000000');
    $req = artifact_request($bad);
    check_clone(!is_wp_error($host->rest_upload_clone_artifact_part($req)), 'Upload accepts opaque chunk');
    $result = $host->rest_complete_clone_artifact($req);
    check_clone(is_wp_error($result) && 422 === $result->data['status'], 'Valid SHA invalid DEFLATE must be rejected');
    check_clone('claimed' === $db->job['status'], 'Invalid gzip must never become READY');
    $valid = gzencode(str_repeat("-- disposable fixture\n", 20000));
    $crc = $valid; $crc[strlen($crc)-8] = chr(ord($crc[strlen($crc)-8]) ^ 1);
    $isize = $valid; $isize[strlen($isize)-1] = chr(ord($isize[strlen($isize)-1]) ^ 1);
    foreach ([$crc, $isize, substr($valid,0,-1), $valid . 'x', $valid . gzencode('second member')] as $bytes) {
        $db = reset_clone(); unlink(STUH_CLONE_ARTIFACT_DIR . '/' . $db->job['id'] . '.0.part');
        $req = artifact_request($bytes); $host->rest_upload_clone_artifact_part($req);
        $result = $host->rest_complete_clone_artifact($req);
        check_clone(is_wp_error($result) && 422 === $result->data['status'] && 'claimed' === $db->job['status'], 'CRC/truncation/trailing/member rejected, no READY');
    }
    $db = reset_clone(); unlink(STUH_CLONE_ARTIFACT_DIR . '/' . $db->job['id'] . '.0.part');
    $req = artifact_request($valid); $host->rest_upload_clone_artifact_part($req);
    check_clone(0600 === (fileperms(STUH_CLONE_ARTIFACT_DIR . '/' . $db->job['id'] . '.0.part') & 0777), 'Uploaded sensitive chunk is private 0600');
    check_clone('already_uploaded' === $host->rest_upload_clone_artifact_part($req)['status'], 'Identical legacy retry accepted');
    $conflict = artifact_request('replacement');
    $result = $host->rest_upload_clone_artifact_part($conflict);
    check_clone(is_wp_error($result) && 409 === $result->data['status'], 'Conflicting chunk must reject instead of overwrite');
    check_clone($valid === file_get_contents(STUH_CLONE_ARTIFACT_DIR . '/' . $db->job['id'] . '.0.part'), 'Original chunk immutable');
    $lock_path = STUH_CLONE_ARTIFACT_DIR . '/' . $db->job['id'] . '.lock';
    $held = fopen($lock_path, 'c'); flock($held, LOCK_EX | LOCK_NB);
    try {
        $before = $db->job;
        foreach (['rest_upload_clone_artifact_part', 'rest_upload_clone_theme_artifact_part', 'rest_upload_clone_parent_theme_artifact_part', 'rest_complete_clone_artifact', 'rest_fail_clone_job'] as $method) {
            $req['message'] = 'fixture failure';
            $result = $host->$method($req);
            check_clone(is_wp_error($result) && in_array($result->data['status'], [409,503], true), 'Busy job lock fails closed: ' . $method);
            check_clone($before === $db->job, 'Busy route does not change state');
        }
    } finally { flock($held, LOCK_UN); fclose($held); }
    $canonical = STUH_CLONE_ARTIFACT_DIR . '/' . $db->job['id'] . '.sql.gz';
    file_put_contents($canonical, 'existing winner');
    $assemble = new ReflectionMethod(STUH_Plugin::class, 'reassemble_clone_artifact');
    $result = $assemble->invoke($host, $db->job['id'], 'database', 1, str_repeat('0',64));
    check_clone(is_wp_error($result) && 'clone_artifact_checksum_failed' === $result->code, 'Full checksum still checked');
    check_clone('existing winner' === file_get_contents($canonical), 'Losing assembly must never truncate or delete canonical winner');
    $req = artifact_request($valid); $req['theme'] = ['parts'=>1, 'sha256'=>hash('sha256','missing ZIP'), 'stylesheet'=>'fixture'];
    check_clone(is_wp_error($host->rest_complete_clone_artifact($req)), 'Missing theme must reject completion');
    check_clone('existing winner' === file_get_contents($canonical), 'Later artifact assembly failure never deletes canonical winner');
    check_clone(!(glob(STUH_CLONE_ARTIFACT_DIR . '/*.assembling-*') ?: []), 'Later failure cleans its unique temporary files');
    unlink($canonical);
    $req = artifact_request($valid);
    $result = $host->rest_complete_clone_artifact($req);
    check_clone(!is_wp_error($result) && 'ready' === $db->job['status'], 'Valid gzip becomes READY');
    check_clone(is_file($canonical) && $valid === file_get_contents($canonical), 'READY must atomically publish validated canonical file');
    check_clone(0600 === (fileperms($canonical) & 0777), 'Published artifact is private 0600');
    check_clone(is_wp_error($host->rest_complete_clone_artifact($req)), 'Late completion rejects READY');
    check_clone(is_wp_error($host->rest_upload_clone_artifact_part($req)), 'Late upload rejects READY');
    check_clone($valid === file_get_contents($canonical), 'Late operations cannot mutate READY canonical');
    $db->job['expires_at'] = '2000-01-01 00:00:00';
    // Busy download/expiry must share exactly the writer lock.
    $held = fopen($lock_path, 'c'); flock($held, LOCK_EX | LOCK_NB);
    try {
        try { $host->rest_download_clone_artifact($req); check_clone(false, 'Busy download must reject'); }
        catch (Download_Error $e) { check_clone(in_array($e->status,[409,503],true), 'Database download shares artifact lock'); }
        $expiry = new Artifact_DB(); $expiry->job = $db->job; $expiry->job['expires_at'] = '2000-01-01 00:00:00'; $GLOBALS['wpdb'] = $expiry;
        $host->cleanup_expired_clone_artifacts();
        check_clone('ready' === $expiry->job['status'] && $valid === file_get_contents($canonical), 'Expiry skips busy artifacts');
    } finally { flock($held, LOCK_UN); fclose($held); $GLOBALS['wpdb'] = $db; }
    $GLOBALS['wpdb'] = $expiry;
    $host->cleanup_expired_clone_artifacts();
    check_clone('expired' === $expiry->job['status'] && !file_exists($canonical), 'Uncontended expiry deletes only after conditional transition');
    $lock_inode = fileinode($lock_path);
    check_clone($lock_inode !== false, 'Persistent lock inode survives cleanup');

    // Real route reentrancy at the ready CAS boundary models overlapping HTTP workers.
    $db = reset_clone(); $req = artifact_request($valid); $host->rest_upload_clone_artifact_part($req);
    $db->before_update = function($db) use ($host, $req, $canonical, $valid) {
        foreach (['rest_complete_clone_artifact','rest_upload_clone_artifact_part','rest_fail_clone_job'] as $method) {
            $req['message'] = 'concurrent loser'; $result = $host->$method($req);
            check_clone(is_wp_error($result) && 409 === $result->data['status'], 'Concurrent operation is fenced: ' . $method);
            check_clone($valid === file_get_contents($canonical), 'Concurrent loser cannot alter published bytes');
        }
    };
    check_clone(!is_wp_error($host->rest_complete_clone_artifact($req)), 'Winner completion succeeds after fenced contenders');
    check_clone($valid === file_get_contents($canonical) && $lock_inode === fileinode($lock_path), 'Winner bytes and persistent lock inode unchanged');
    unlink($canonical);

    // Non-locking watchdog/terminal transitions still win the conditional DB write.
    foreach (['failed','expired','cancelled','ready'] as $terminal) {
        $db = reset_clone(); $req = artifact_request($valid); $host->rest_upload_clone_artifact_part($req);
        $db->before_update = function($db) use ($terminal, $canonical) {
            $db->job['status'] = $terminal;
            if ('ready' === $terminal) { file_put_contents($canonical, 'authoritative winner'); }
        };
        $result = $host->rest_complete_clone_artifact($req);
        check_clone(is_wp_error($result) && $terminal === $db->job['status'], 'Completion cannot resurrect terminal ' . $terminal);
        if ('ready' === $terminal) { check_clone('authoritative winner' === file_get_contents($canonical), 'Losing CAS never deletes canonical winner'); }
        check_clone(!(glob(STUH_CLONE_ARTIFACT_DIR . '/*.assembling-*') ?: []), 'Only own assembly temporaries cleaned');
        if(file_exists($canonical)) { unlink($canonical); }
        foreach(glob(STUH_CLONE_ARTIFACT_DIR . '/*.part') ?: [] as $part) { unlink($part); }
    }

    // Theme/parent archives remain opaque ZIP payloads, not gzip streams.
    $db = reset_clone(); $req = artifact_request($valid); $host->rest_upload_clone_artifact_part($req);
    $zip = "PK\x03\x04disposable archive fixture"; $theme = artifact_request($zip);
    $host->rest_upload_clone_theme_artifact_part($theme); $host->rest_upload_clone_parent_theme_artifact_part($theme);
    $req['theme'] = ['parts'=>1, 'sha256'=>hash('sha256',$zip), 'stylesheet'=>'fixture'];
    $req['parent_theme'] = ['parts'=>1, 'sha256'=>hash('sha256',$zip), 'stylesheet'=>'parent'];
    check_clone(!is_wp_error($host->rest_complete_clone_artifact($req)), 'Theme ZIPs are not subjected to database gzip validation');
    foreach (['.sql.gz','.theme.zip','.parent-theme.zip'] as $suffix) {
        $path = STUH_CLONE_ARTIFACT_DIR . '/' . $db->job['id'] . $suffix;
        check_clone(0600 === (fileperms($path) & 0777), 'Every published artifact is private'); unlink($path);
    }
    // A DB error after atomic publication must be retryable without rewriting bytes.
    $db = reset_clone(); $req = artifact_request($valid); $host->rest_upload_clone_artifact_part($req);
    $db->fail_update = true;
    check_clone(is_wp_error($host->rest_complete_clone_artifact($req)) && 'claimed' === $db->job['status'], 'DB error never fabricates READY');
    $published_inode = fileinode($canonical); $db->fail_update = false;
    check_clone(!is_wp_error($host->rest_complete_clone_artifact($req)), 'Retry reconciles identical already-published artifact');
    check_clone($published_inode === fileinode($canonical) && $valid === file_get_contents($canonical), 'Reconciliation never replaces existing canonical inode');
    unlink($canonical);
    foreach (['rest_complete_clone_artifact','rest_upload_clone_artifact_part'] as $method) {
        foreach (['','wrong-key','private-test-key'] as $key) {
            $db = reset_clone(); $req = artifact_request($valid); $req->headers['X-STU-Key'] = $key;
            if ('private-test-key' === $key) { $db->job['client_id'] = 'foreign-client'; }
            $before = $db->job; $result = $host->$method($req);
            check_clone(is_wp_error($result) && ('' === $key ? 401 : ('wrong-key' === $key ? 403 : 409)) === $result->data['status'], 'Strict key and ownership unchanged: ' . $method);
            check_clone($before === $db->job && !file_exists($canonical), 'Rejected owner has no artifact or state effects');
        }
    }
    // tempnam must not silently fall back outside the private artifact directory.
    $db = reset_clone(); $req = artifact_request($valid); $host->rest_upload_clone_artifact_part($req);
    chmod(STUH_CLONE_ARTIFACT_DIR, 0500);
    set_error_handler(static function() { return true; });
    try {
        $fallback = $assemble->invoke($host, $db->job['id'], 'database', 1, hash('sha256',$valid));
    } finally { restore_error_handler(); chmod(STUH_CLONE_ARTIFACT_DIR,0700); }
    if (is_array($fallback)) { unlink($fallback['path']); }
    check_clone(is_wp_error($fallback), 'Private directory write failure must never fall back to shared temp storage');
    echo "Clone integrity: passed\n";
} finally {
    foreach(glob(STUH_CLONE_ARTIFACT_DIR . '/*') ?: [] as $file) { unlink($file); }
    if(is_dir(STUH_CLONE_ARTIFACT_DIR)) { rmdir(STUH_CLONE_ARTIFACT_DIR); }
}
