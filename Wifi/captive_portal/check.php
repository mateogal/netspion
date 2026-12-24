<?php
// Lab-only WPA verification. PHP >= 7.4 for shell-free proc_open(argv).
// Do not add candidate values to responses, error logs, argv or persistent files.
ini_set('display_errors', '0');
umask(0077);
header('Content-Type: application/json');
header('Cache-Control: no-store');
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    http_response_code(405);
    echo json_encode('error');
    exit;
}
if ((int)($_SERVER['CONTENT_LENGTH'] ?? 0) > 1024) {
    http_response_code(413);
    echo json_encode('error');
    exit;
}
$password = $_POST['pass_value'] ?? ($_POST['key1'] ?? null);
if (!is_string($password) ||
    !(preg_match('/^[\x20-\x7e]{8,63}$/D', $password) || preg_match('/^[a-fA-F0-9]{64}$/D', $password))) {
    http_response_code(400);
    echo json_encode('error');
    exit;
}
$candidate = null;
$process = null;
$pipes = [];
$matched = false;
try {
    $config = json_decode(file_get_contents(base64_decode('NETSPION_CONFIG_BASE64')), true, 8, JSON_THROW_ON_ERROR);
    $candidate = tempnam($config['directory'], '.candidate-');
    if ($candidate === false || !chmod($candidate, 0600)) {
        throw new RuntimeException('temporary storage unavailable');
    }
    if (file_put_contents($candidate, $password . "\n", LOCK_EX) === false) {
        throw new RuntimeException('temporary storage unavailable');
    }
    $password = null;
    $process = proc_open(
        ['/usr/bin/cowpatty', '-f', $candidate, '-r', $config['capture'], '-s', $config['ssid']],
        [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $pipes, null, null, ['bypass_shell' => true]
    );
    if (!is_resource($process)) {
        throw new RuntimeException('verifier unavailable');
    }
    stream_set_blocking($pipes[1], false);
    stream_set_blocking($pipes[2], false);
    $deadline = microtime(true) + 10;
    $output = '';
    do {
        // Keep a bounded rolling window, never log cowpatty's secret-bearing output.
        $output = substr($output . stream_get_contents($pipes[1], 4096), -8192);
        stream_get_contents($pipes[2], 4096);
        $matched = $matched || strpos($output, 'The PSK is') !== false;
        $status = proc_get_status($process);
        if (!$status['running']) {
            $output = substr($output . stream_get_contents($pipes[1], 4096), -8192);
            $matched = $matched || strpos($output, 'The PSK is') !== false;
            break;
        }
        usleep(10000);
    } while (microtime(true) < $deadline);
    if ($status['running']) {
        proc_terminate($process);
        usleep(100000);
        if (proc_get_status($process)['running']) {
            proc_terminate($process, 9);
        }
        $matched = false;
    }
    if ($matched) {
        file_put_contents($config['success'], json_encode(['verified' => true]), LOCK_EX);
        chmod($config['success'], 0600);
    }
} catch (Throwable $error) {
    // Deliberately exclude exception text: tools can include submitted secrets.
    http_response_code(503);
    $matched = false;
} finally {
    foreach ($pipes as $pipe) {
        if (is_resource($pipe)) fclose($pipe);
    }
    if (is_resource($process)) proc_close($process);
    if (is_string($candidate)) unlink($candidate);
    $password = null;
}
echo json_encode($matched ? 'ok' : 'error');

