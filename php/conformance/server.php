<?php

declare(strict_types=1);

use React\EventLoop\Loop;
use React\Http\HttpServer;
use React\Socket\SocketServer;

require __DIR__ . '/../vendor/autoload.php';
require __DIR__ . '/Harness.php';

$options = getopt('', ['port:', 'exit-with-stdin', 'sqlite']);
$port = $options['port'] ?? '0';
if (!ctype_digit($port) || (int) $port > 65535) {
    throw new InvalidArgumentException('Invalid port');
}
if (isset($options['sqlite'])) {
    $database = tempnam(sys_get_temp_dir(), 'oauth2-');
    $tokens = tempnam(sys_get_temp_dir(), 'oauth-tokens-');
    $child = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", __DIR__ . '/router.php'], [
        0 => ['file', '/dev/null', 'r'], 1 => STDERR, 2 => ['pipe', 'w'],
    ], $pipes, env_vars: ['HARNESS_DB' => $database,'HARNESS_TOKENS' => $tokens] + getenv());
    register_shutdown_function(static function () use ($child, $database, $tokens): void {
        proc_terminate($child);
        proc_close($child);
        unlink($database);
        unlink($tokens);
    });
    $startup = fgets($pipes[2]);
    if (!preg_match('~http://127\.0\.0\.1:[1-9][0-9]*~', (string) $startup, $match)) {
        throw new RuntimeException('Could not start SQLite harness: ' . $startup);
    }
    $url = $match[0];
    Loop::addReadStream($pipes[2], static function ($stream): void {
        $line = fgets($stream);
        if ($line === false) {
            throw new RuntimeException('SQLite harness exited');
        }
        fwrite(STDERR, $line);
    });
} else {
    $socket = new SocketServer("127.0.0.1:$port");
    $harness = new Harness(server: new ServerHarness(new PDO('sqlite::memory:')), browser: new BffHarness(null));
    // Identity batch requests include 40,000 operations for the counter eviction test.
    // Buffer raw bytes only. Form parsing belongs to the protocol layer.
    $server = new HttpServer(
        new React\Http\Middleware\StreamingRequestMiddleware(),
        new React\Http\Middleware\LimitConcurrentRequestsMiddleware(8),
        new React\Http\Middleware\RequestBodyBufferMiddleware(8 * 1024 * 1024),
        $harness->handle(...),
    );
    $server->listen($socket);
    $url = str_replace('tcp://', 'http://', $socket->getAddress());
}
if (isset($options['exit-with-stdin'])) {
    Loop::addReadStream(STDIN, static function ($stream): void {
        if (fread($stream, 8192) === '') {
            exit(0);
        }
    });
}
foreach ([SIGINT, SIGTERM] as $signal) {
    Loop::addSignal($signal, static function (): never {
        exit(0);
    });
}
echo "Listening on $url\n";
Loop::run();
