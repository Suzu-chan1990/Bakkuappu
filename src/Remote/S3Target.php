<?php
declare(strict_types=1);

namespace Bakkuappu\Remote;

use RuntimeException;

/**
 * S3-compatible storage (AWS S3, Backblaze B2, Wasabi, Hetzner Object Storage, MinIO, ...).
 *
 * Requests are signed with AWS Signature Version 4 and sent through the WordPress HTTP API.
 * Files above PART_SIZE are uploaded as multipart uploads: every part carries Content-MD5 and
 * its signed SHA-256, so the storage rejects damaged parts; an interrupted upload resumes with
 * the parts that are missing (state file next to the backup in the vault). After the upload
 * the object size is compared with the local file.
 *
 * Bakkuappu only needs permission to write, read and list - never to delete. With Object Lock
 * (default retention on the bucket) uploaded backups cannot be removed from the server side.
 */
final class S3Target implements Target
{
    private const int PART_SIZE = 64 * 1024 * 1024;
    private const int TRIES = 4;

    private string $scheme;
    private string $host;
    private string $region;
    private string $bucket;
    private string $prefix;
    private string $key;
    private string $secret;
    private bool $pathStyle;

    /**
     * @param array<string,mixed> $c
     */
    public function __construct(array $c)
    {
        foreach (['endpoint', 'bucket', 'key', 'secret'] as $need) {
            if (!isset($c[$need]) || !is_string($c[$need]) || trim($c[$need]) === '') {
                throw new RuntimeException('"' . $need . '" is missing.');
            }
        }
        $endpoint = trim((string) $c['endpoint']);
        if (!preg_match('#^https?://#i', $endpoint)) $endpoint = 'https://' . $endpoint;
        $u = wp_parse_url($endpoint);
        if (!is_array($u) || empty($u['host'])) throw new RuntimeException('"endpoint" is not a valid URL.');
        $this->scheme = strtolower((string) ($u['scheme'] ?? 'https'));
        $this->host = strtolower((string) $u['host']) . (isset($u['port']) ? ':' . (int) $u['port'] : '');
        $this->region = trim((string) ($c['region'] ?? '')) ?: 'us-east-1';
        $this->bucket = trim((string) $c['bucket']);
        $prefix = trim((string) ($c['prefix'] ?? ''), " /");
        $this->prefix = $prefix === '' ? '' : $prefix . '/';
        $this->key = trim((string) $c['key']);
        $this->secret = trim((string) $c['secret']);
        $this->pathStyle = !empty($c['path_style']);
    }

    public function id(): string
    {
        return 's3';
    }

    public function label(): string
    {
        return 'S3 ' . $this->bucket . '/' . $this->prefix . ' (' . $this->host . ')';
    }

    // ---------------------------------------------------------------- requests

    /**
     * Host and path for an object key ('' = bucket root, for listing).
     *
     * @return array{0:string,1:string}
     */
    private function location(string $objectKey): array
    {
        $encoded = implode('/', array_map('rawurlencode', explode('/', $objectKey)));
        if ($this->pathStyle) {
            return [$this->host, '/' . rawurlencode($this->bucket) . '/' . $encoded];
        }
        return [$this->bucket . '.' . $this->host, '/' . $encoded];
    }

    /**
     * Signed request (AWS Signature Version 4).
     *
     * @param array<string,string> $query
     * @param array<string,string> $headers
     * @param array<string,mixed> $http extra arguments for wp_remote_request (stream, filename)
     * @return array{code:int,body:string,headers:array<string,string>}
     */
    private function request(string $method, string $objectKey, array $query = [], string $body = '', array $headers = [], array $http = []): array
    {
        [$host, $path] = $this->location($objectKey);
        $payloadHash = hash('sha256', $body);
        $amzDate = gmdate('Ymd\THis\Z');
        $date = substr($amzDate, 0, 8);

        $headers = array_change_key_case($headers, CASE_LOWER) + [
            'host'                 => $host,
            'x-amz-content-sha256' => $payloadHash,
            'x-amz-date'           => $amzDate,
        ];
        ksort($headers);

        ksort($query);
        $canonicalQuery = implode('&', array_map(
            static fn (string $k, string $v): string => rawurlencode($k) . '=' . rawurlencode($v),
            array_keys($query),
            array_values($query)
        ));
        $canonicalHeaders = '';
        foreach ($headers as $k => $v) {
            $canonicalHeaders .= $k . ':' . trim((string) preg_replace('/\s+/', ' ', $v)) . "\n";
        }
        $signedHeaders = implode(';', array_keys($headers));
        $canonicalRequest = $method . "\n" . $path . "\n" . $canonicalQuery . "\n" . $canonicalHeaders . "\n" . $signedHeaders . "\n" . $payloadHash;

        $scope = $date . '/' . $this->region . '/s3/aws4_request';
        $stringToSign = "AWS4-HMAC-SHA256\n" . $amzDate . "\n" . $scope . "\n" . hash('sha256', $canonicalRequest);
        $kDate = hash_hmac('sha256', $date, 'AWS4' . $this->secret, true);
        $kRegion = hash_hmac('sha256', $this->region, $kDate, true);
        $kService = hash_hmac('sha256', 's3', $kRegion, true);
        $kSigning = hash_hmac('sha256', 'aws4_request', $kService, true);
        $signature = hash_hmac('sha256', $stringToSign, $kSigning);

        $headers['authorization'] = 'AWS4-HMAC-SHA256 Credential=' . $this->key . '/' . $scope . ', SignedHeaders=' . $signedHeaders . ', Signature=' . $signature;
        unset($headers['host']);

        $url = $this->scheme . '://' . $host . $path . ($canonicalQuery !== '' ? '?' . $canonicalQuery : '');
        $args = $http + [
            'method'      => $method,
            'headers'     => $headers,
            'body'        => $body === '' && in_array($method, ['GET', 'HEAD'], true) ? null : $body,
            'timeout'     => 900,
            'redirection' => 0,
        ];
        $last = '';
        for ($try = 1; $try <= self::TRIES; $try++) {
            $r = wp_remote_request($url, $args);
            if (is_wp_error($r)) {
                $last = $r->get_error_message();
            } else {
                $code = (int) wp_remote_retrieve_response_code($r);
                $out = [
                    'code'    => $code,
                    'body'    => (string) wp_remote_retrieve_body($r),
                    'headers' => array_change_key_case((array) wp_remote_retrieve_headers($r)->getAll(), CASE_LOWER),
                ];
                // Retry server-side and throttling errors, return everything else
                if ($code < 500 && $code !== 429) return $out;
                $last = 'HTTP ' . $code . ' ' . self::error($out['body']);
            }
            if ($try < self::TRIES) sleep(2 ** $try);
        }
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
        throw new RuntimeException($method . ' ' . $objectKey . ' failed after ' . self::TRIES . ' attempts: ' . $last);
    }

    /** Short error text from an S3 XML error body. */
    private static function error(string $body): string
    {
        if (preg_match('#<Code>(.*?)</Code>#s', $body, $c)) {
            $m = preg_match('#<Message>(.*?)</Message>#s', $body, $mm) ? ': ' . $mm[1] : '';
            return $c[1] . $m;
        }
        return trim(substr(wp_strip_all_tags($body), 0, 200));
    }

    /**
     * @param array{code:int,body:string} $r
     */
    private static function expect(array $r, string $what, int ...$ok): void
    {
        if (!in_array($r['code'], $ok ?: [200], true)) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
            throw new RuntimeException($what . ' failed: HTTP ' . $r['code'] . ' ' . self::error($r['body']));
        }
    }

    // ---------------------------------------------------------------- Target

    public function upload(string $path, string $name, callable $log): void
    {
        $size = (int) filesize($path);
        $objectKey = $this->prefix . $name;
        if ($size <= self::PART_SIZE) {
            $data = (string) file_get_contents($path);
            $r = $this->request('PUT', $objectKey, [], $data, ['content-md5' => base64_encode(md5($data, true)), 'content-type' => 'application/octet-stream']);
            self::expect($r, 'Upload of ' . $name);
        } else {
            $this->multipart($path, $name, $objectKey, $size, $log);
        }
        // Check: the object must have exactly the size of the local file
        $head = $this->request('HEAD', $objectKey);
        self::expect($head, 'Check of ' . $name);
        $remote = (int) ($head['headers']['content-length'] ?? -1);
        if ($remote !== $size) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
            throw new RuntimeException('Check of ' . $name . ' failed: ' . $remote . ' bytes on S3, ' . $size . ' bytes local.');
        }
    }

    /**
     * Multipart upload with resume: the upload id and finished parts are kept in a state file
     * next to the backup until the upload is complete.
     */
    private function multipart(string $path, string $name, string $objectKey, int $size, callable $log): void
    {
        $statePath = $path . '.s3-upload.json';
        $parts = (int) ceil($size / self::PART_SIZE);
        $state = json_decode((string) @file_get_contents($statePath), true);
        if (!is_array($state) || ($state['size'] ?? 0) !== $size || ($state['key'] ?? '') !== $objectKey || empty($state['upload_id'])) {
            $r = $this->request('POST', $objectKey, ['uploads' => ''], '', ['content-type' => 'application/octet-stream']);
            self::expect($r, 'Start of the upload of ' . $name);
            if (!preg_match('#<UploadId>(.*?)</UploadId>#s', $r['body'], $m)) throw new RuntimeException('Start of the upload of ' . $name . ': no upload id in the answer.');
            $state = ['key' => $objectKey, 'size' => $size, 'upload_id' => html_entity_decode($m[1], ENT_QUOTES | ENT_XML1), 'etags' => []];
            $this->saveState($statePath, $state);
        } else {
            $log(sprintf('Resuming the upload of %s: %d of %d parts already on S3.', $name, count($state['etags']), $parts));
        }

        $h = fopen($path, 'rb');
        if (!$h) throw new RuntimeException('Backup file could not be opened: ' . $name);
        try {
            $start = microtime(true);
            $sent = 0;
            for ($n = 1; $n <= $parts; $n++) {
                if (isset($state['etags'][(string) $n])) continue;
                fseek($h, ($n - 1) * self::PART_SIZE);
                $data = (string) fread($h, self::PART_SIZE);
                while (strlen($data) < self::PART_SIZE && !feof($h)) {
                    $more = fread($h, self::PART_SIZE - strlen($data));
                    if ($more === false || $more === '') break;
                    $data .= $more;
                }
                // Explicit content type: without it, HTTP clients send a form content type and
                // some servers and proxies drop the body
                $r = $this->request('PUT', $objectKey, ['partNumber' => (string) $n, 'uploadId' => $state['upload_id']], $data, ['content-md5' => base64_encode(md5($data, true)), 'content-type' => 'application/octet-stream']);
                self::expect($r, 'Upload of part ' . $n . ' of ' . $name);
                $etag = (string) ($r['headers']['etag'] ?? '');
                if ($etag === '') throw new RuntimeException('Upload of part ' . $n . ' of ' . $name . ': no ETag in the answer.');
                $state['etags'][(string) $n] = $etag;
                $this->saveState($statePath, $state);
                $sent += strlen($data);
                if ($n % 16 === 0 || $n === $parts) {
                    $secs = max(0.001, microtime(true) - $start);
                    $log(sprintf('  %s: part %d of %d (%.1f MB/s)', $name, $n, $parts, $sent / 1048576 / $secs));
                }
            }
        } finally {
            fclose($h);
        }

        $xml = '<CompleteMultipartUpload>';
        for ($n = 1; $n <= $parts; $n++) {
            $xml .= '<Part><PartNumber>' . $n . '</PartNumber><ETag>' . htmlspecialchars((string) $state['etags'][(string) $n], ENT_XML1) . '</ETag></Part>';
        }
        $xml .= '</CompleteMultipartUpload>';
        $r = $this->request('POST', $objectKey, ['uploadId' => $state['upload_id']], $xml, ['content-type' => 'application/xml']);
        // S3 can answer 200 with an error in the body
        if ($r['code'] !== 200 || str_contains($r['body'], '<Error>')) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
            throw new RuntimeException('Completing the upload of ' . $name . ' failed: HTTP ' . $r['code'] . ' ' . self::error($r['body']));
        }
        @unlink($statePath);
    }

    /** @param array<string,mixed> $state */
    private function saveState(string $statePath, array $state): void
    {
        @file_put_contents($statePath . '.tmp', (string) wp_json_encode($state), LOCK_EX);
        @chmod($statePath . '.tmp', 0600);
        @rename($statePath . '.tmp', $statePath);
    }

    public function listFiles(): array
    {
        $out = [];
        $token = '';
        do {
            $q = ['list-type' => '2', 'prefix' => $this->prefix];
            if ($token !== '') $q['continuation-token'] = $token;
            $r = $this->request('GET', '', $q);
            self::expect($r, 'Listing the bucket');
            if (preg_match_all('#<Contents>.*?<Key>(.*?)</Key>.*?<Size>(\d+)</Size>.*?</Contents>#s', $r['body'], $m, PREG_SET_ORDER)) {
                foreach ($m as $item) {
                    $k = html_entity_decode($item[1], ENT_QUOTES | ENT_XML1);
                    $rel = substr($k, strlen($this->prefix));
                    if ($rel !== '' && !str_contains($rel, '/')) $out[$rel] = (int) $item[2];
                }
            }
            $token = preg_match('#<IsTruncated>true</IsTruncated>#', $r['body']) && preg_match('#<NextContinuationToken>(.*?)</NextContinuationToken>#s', $r['body'], $t)
                ? html_entity_decode($t[1], ENT_QUOTES | ENT_XML1) : '';
        } while ($token !== '');
        return $out;
    }

    public function download(string $name, string $dest): void
    {
        $tmp = $dest . '.part';
        $r = $this->request('GET', $this->prefix . $name, [], '', [], ['stream' => true, 'filename' => $tmp]);
        if ($r['code'] !== 200) {
            $body = (string) @file_get_contents($tmp, false, null, 0, 4096);
            @unlink($tmp);
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
            throw new RuntimeException('Download of ' . $name . ' failed: HTTP ' . $r['code'] . ' ' . self::error($body));
        }
        $expected = (int) ($r['headers']['content-length'] ?? -1);
        clearstatcache(true, $tmp);
        if ($expected >= 0 && filesize($tmp) !== $expected) {
            @unlink($tmp);
            throw new RuntimeException('Download of ' . $name . ' is incomplete.');
        }
        if (!@rename($tmp, $dest)) {
            @unlink($tmp);
            throw new RuntimeException('Downloaded file could not be moved into the vault: ' . $name);
        }
    }

    public function putText(string $name, string $content): void
    {
        $r = $this->request('PUT', $this->prefix . $name, [], $content, ['content-md5' => base64_encode(md5($content, true)), 'content-type' => 'application/json']);
        self::expect($r, 'Upload of ' . $name);
    }

    public function getText(string $name): string
    {
        $r = $this->request('GET', $this->prefix . $name);
        self::expect($r, 'Download of ' . $name);
        return $r['body'];
    }

    /**
     * Signature only (for the self test against known values).
     *
     * @internal
     * @param array<string,string> $query
     * @param array<string,string> $headers
     */
    public function signForTest(string $method, string $objectKey, array $query, string $body, array $headers, string $amzDate): string
    {
        [$host, $path] = $this->location($objectKey);
        $payloadHash = hash('sha256', $body);
        $date = substr($amzDate, 0, 8);
        $headers = array_change_key_case($headers, CASE_LOWER) + ['host' => $host, 'x-amz-content-sha256' => $payloadHash, 'x-amz-date' => $amzDate];
        ksort($headers);
        ksort($query);
        $cq = implode('&', array_map(static fn (string $k, string $v): string => rawurlencode($k) . '=' . rawurlencode($v), array_keys($query), array_values($query)));
        $ch = '';
        foreach ($headers as $k => $v) $ch .= $k . ':' . trim($v) . "\n";
        $sh = implode(';', array_keys($headers));
        $cr = $method . "\n" . $path . "\n" . $cq . "\n" . $ch . "\n" . $sh . "\n" . $payloadHash;
        $scope = $date . '/' . $this->region . '/s3/aws4_request';
        $sts = "AWS4-HMAC-SHA256\n" . $amzDate . "\n" . $scope . "\n" . hash('sha256', $cr);
        $k = hash_hmac('sha256', 'aws4_request', hash_hmac('sha256', 's3', hash_hmac('sha256', $this->region, hash_hmac('sha256', $date, 'AWS4' . $this->secret, true), true), true), true);
        return hash_hmac('sha256', $sts, $k);
    }
}
