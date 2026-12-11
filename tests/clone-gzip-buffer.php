<?php
/** Native gzip buffering regression through real host upload/completion routes. */
$argv[1] = 'fixture';
require __DIR__ . '/clone-failure.php';
define('DAY_IN_SECONDS', 86400);
class Buffer_Gzip_Request extends WP_REST_Request {
    public function get_json_params() { return $this->params; }
}
function buffer_gzip_request(string $bytes) {
    $req = new Buffer_Gzip_Request();
    $base = clone_request(); $req->params = $base->params; $req->headers = $base->headers;
    $req->body = $bytes;
    $req->headers['X-STU-Chunk-SHA256'] = hash('sha256', $bytes);
    $req['parts'] = 1; $req['sha256'] = hash('sha256', $bytes);
    return $req;
}
try {
    check_clone(is_dir(STUH_CLONE_ARTIFACT_DIR) || mkdir(STUH_CLONE_ARTIFACT_DIR, 0700, true), 'Private fixture directory exists');
    // Synthetic non-SQL input. On affected PHP/zlib builds the third 1 KiB
    // inflate returns a valid 16 KiB string with nonfatal ZLIB_BUF_ERROR.
    $random = '';
    for ($i = 0; $i < 8192; $i++) { $random .= hash('sha256', 'seed-fixed-' . $i, true); }
    $pattern = substr($random, 15525, 2700);
    $data = substr($random, 0, 165) . substr(str_repeat($pattern, 27), 0, 72452);
    $native = tempnam(STUH_CLONE_ARTIFACT_DIR, 'native-buffer-');
    $stream = gzopen($native, 'wb6');
    for ($i = 0; $i < strlen($data); $i += 8192) {
        $chunk = substr($data, $i, 8192);
        check_clone(gzwrite($stream, $chunk) === strlen($chunk), 'Native fixture writes are complete');
    }
    check_clone(gzclose($stream), 'Native fixture closes successfully');
    $valid = file_get_contents($native); unlink($native);
    check_clone(gzdecode($valid) === $data, 'Independent decoder validates complete native gzip bytes');
    unset($data, $random, $pattern);

    $db = reset_clone(); $req = buffer_gzip_request($valid);
    check_clone(!is_wp_error($host->rest_upload_clone_artifact_part($req)), 'Native gzip chunk is uploaded');
    $result = $host->rest_complete_clone_artifact($req);
    check_clone(!is_wp_error($result) && $db->job['status'] === 'ready', 'Complete healthy gzip must not be rejected for intermediate ZLIB_BUF_ERROR');
    $canonical = STUH_CLONE_ARTIFACT_DIR . '/' . $db->job['id'] . '.sql.gz';
    check_clone(file_get_contents($canonical) === $valid, 'Publication preserves validated compressed bytes');
    unlink($canonical);

    $crc = $valid; $crc[strlen($crc)-8] = chr(ord($crc[strlen($crc)-8]) ^ 1);
    $isize = $valid; $isize[strlen($isize)-1] = chr(ord($isize[strlen($isize)-1]) ^ 1);
    foreach ([$crc, $isize, substr($valid,0,-1), substr($valid,0,3072), $valid . 'x', $valid . gzencode('second member')] as $bad) {
        foreach (glob(STUH_CLONE_ARTIFACT_DIR . '/*.part') ?: [] as $part) { unlink($part); }
        $db = reset_clone(); $req = buffer_gzip_request($bad);
        check_clone(!is_wp_error($host->rest_upload_clone_artifact_part($req)), 'Invalid-control bytes upload opaquely');
        $result = $host->rest_complete_clone_artifact($req);
        check_clone(is_wp_error($result) && $result->code === 'clone_artifact_gzip_invalid' && $result->data['status'] === 422, 'Invalid CRC/size/truncation/trailing/member still rejected after buffering boundary');
        check_clone($db->job['status'] === 'claimed' && !file_exists($canonical), 'Invalid control cannot publish or become READY');
        check_clone(!(glob(STUH_CLONE_ARTIFACT_DIR . '/*.assembling-*') ?: []), 'Rejected assembly leaves no private temporary');
    }
    echo "Clone gzip buffering: native acceptance and malformed controls passed\n";
} finally {
    foreach (glob(STUH_CLONE_ARTIFACT_DIR . '/*') ?: [] as $file) { if (is_file($file)) { unlink($file); } }
    if (is_dir(STUH_CLONE_ARTIFACT_DIR)) { rmdir(STUH_CLONE_ARTIFACT_DIR); }
}
