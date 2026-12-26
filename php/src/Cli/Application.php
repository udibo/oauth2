<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Cli;

use DateTimeImmutable;
use InvalidArgumentException;
use Nyholm;
use Psr;
use React;
use RuntimeException;
use SensitiveParameter;
use Throwable;
use Udibo\OAuth2\Secret;

/** @internal Command dispatcher. Keep private key output separate from diagnostics. */
final class Application
{
    /**
     * @param list<string> $args
     * @param resource $stdout
     * @param resource $stderr
     * @param \Closure():void $loop
     */
    public static function run(#[SensitiveParameter] array $args, $stdout, $stderr, \Closure $loop): int
    {
        $commands = [
            'idp dev' => '[--config FILE] [--hostname HOST] [--port PORT] [--issuer URL] [--admin-token TOKEN] [--unsafe-remote-access]' . "\nDevelopment only. Install react/http and nyholm/psr7. Defaults to 127.0.0.1:9000. Use IDP_ADMIN_TOKEN and IDP_SIGNING_KEY to supply secrets.",
            'oidc keygen' => '[--alg ES256|RS256|ML-DSA-44|ML-DSA-65|ML-DSA-87]' . "\nGenerate a private signing JWK on stdout. The default is ES256.",
            'oidc rotate' => '--keys FILE (--out FILE | --stdout) --token-lifetime SECONDS [--alg ALG]' . "\nRotate one signing algorithm. Use a private JWK, list of keys, or {current, previous} object. Defaults to the first current algorithm. Supply the longest token lifetime in seconds. Output includes private keys.",
        ];
        if ($args === ['--version'] || $args === ['-V']) {
            $manifest = json_decode((string) file_get_contents(__DIR__ . '/../../composer.json'), flags: JSON_THROW_ON_ERROR);
            if (!$manifest instanceof \stdClass || !$manifest->extra instanceof \stdClass || !is_string($manifest->extra->{'release-version'})) {
                return 1;
            }
            fwrite($stdout, 'udibo-oauth2 ' . $manifest->extra->{'release-version'} . "\n");
            return 0;
        }
        $usage = "Usage: udibo-oauth2 <command> [options]\n  " . implode("\n  ", array_keys($commands)) . "\n";
        $help = in_array('--help', $args, true) || in_array('-h', $args, true);
        $group = array_shift($args);
        $name = array_shift($args);
        $command = "$group $name";
        if ($help) {
            fwrite($stdout, isset($commands[$command]) ? "Usage: udibo-oauth2 $command " . $commands[$command] . "\n" : $usage);
            return 0;
        }
        if (!isset($commands[$command])) {
            fwrite($stderr, $usage);
            return 1;
        }
        $clock = new class implements Psr\Clock\ClockInterface {
            public function now(): DateTimeImmutable
            {
                return new DateTimeImmutable();
            }
        };
        try {
            if ($command === 'idp dev') {
                if (!class_exists(React\Http\HttpServer::class) || !class_exists(Nyholm\Psr7\Factory\Psr17Factory::class)) {
                    fwrite($stderr, "Run composer require --dev react/http nyholm/psr7 to use idp dev.\n");
                    return 1;
                }
                try {
                    $options = [];
                    while ($args !== []) {
                        $flag = array_shift($args);
                        if (isset($options[$flag])) {
                            throw new InvalidArgumentException();
                        }
                        if ($flag === '--unsafe-remote-access') {
                            $options[$flag] = true;
                        } elseif (in_array($flag, ['--config','--issuer','--port','--hostname','--admin-token'], true)
                            && isset($args[0]) && !str_starts_with($args[0], '--') && $args[0] !== '') {
                            $options[$flag] = array_shift($args);
                        } else {
                            throw new InvalidArgumentException();
                        }
                    }
                    $file = $options['--config'] ?? null;
                    $json = null;
                    if ($file !== null) {
                        if (str_contains($file, '://') || !is_file($file) || ($raw = @file_get_contents($file, false, null, 0, 1048577)) === false || strlen($raw) > 1048576) {
                            throw new InvalidArgumentException();
                        }
                        $json = new Secret($raw);
                    }
                    $key = getenv('IDP_SIGNING_KEY');
                    $config = new ProviderConfig($json, $key === false || $key === '' ? null : new Secret($key));
                    $token = $options['--admin-token'] ?? getenv('IDP_ADMIN_TOKEN');
                    $admin = new Secret($token === false || $token === '' ? bin2hex(random_bytes(32)) : $token);
                    $host = $options['--hostname'] ?? $config->host;
                    $port = (string) ($options['--port'] ?? $config->port);
                    if (preg_match('/^[0-9]{1,5}$/D', $port) !== 1 || (int) $port > 65535) {
                        throw new InvalidArgumentException();
                    }
                    if ($host === 'localhost') {
                        $host = '127.0.0.1';
                    }
                    if ($host === '[::1]') {
                        $host = '::1';
                    }
                    if (filter_var($host, FILTER_VALIDATE_IP) === false || (!isset($options['--unsafe-remote-access']) && !in_array($host, ['127.0.0.1','::1'], true))) {
                        throw new InvalidArgumentException();
                    }
                    $address = str_contains($host, ':') ? "[$host]" : $host;
                    $socket = new React\Socket\SocketServer("$address:$port");
                    $bound = str_replace('tcp://', 'http://', $socket->getAddress() ?? throw new RuntimeException());
                    $local = str_replace(['http://0.0.0.0:', 'http://[::]:'], 'http://localhost:', $bound);
                    $issuer = $options['--issuer'] ?? $config->issuer ?? $local;
                    $factory = new Nyholm\Psr7\Factory\Psr17Factory();
                    $provider = new Provider($config, $issuer, $admin, $clock, $factory, $factory, substr($local, 7));
                    $server = new React\Http\HttpServer(
                        new React\Http\Middleware\StreamingRequestMiddleware(),
                        new React\Http\Middleware\LimitConcurrentRequestsMiddleware(8),
                        new React\Http\Middleware\RequestBodyBufferMiddleware(65536),
                        $provider->handle(...),
                    );
                    $server->listen($socket);
                    fwrite($stdout, "Development only. Do not expose this server to the public internet.\nListening on $local\nIssuer $issuer\n");
                    $algorithms = $config->keys->algorithms();
                    fwrite($stdout, 'ID token algorithms: ' . implode(', ', $algorithms) . " (default {$algorithms[0]}, client option idTokenSignedResponseAlg)\n");
                    $loop();
                    $socket->close();
                    return 0;
                } catch (Throwable) {
                    if (isset($socket)) {
                        $socket->close();
                    }
                    fwrite($stderr, "idp dev failed. Check configuration, binding, issuer, signing keys and admin token (minimum 16 characters). Use --help for usage.\n");
                    return 1;
                }
            }
            KeyCommand::run((string) $name, $args, static function (#[SensitiveParameter] Secret $secret) use ($stdout): void {
                $bytes = $secret->expose() . "\n";
                if (fwrite($stdout, $bytes) !== strlen($bytes)) {
                    throw new RuntimeException('Incomplete write');
                }
            }, static function (string $message) use ($stderr): void {
                fwrite($stderr, $message . "\n");
            }, $clock);
            return 0;
        } catch (InvalidArgumentException $error) {
            fwrite($stderr, "$command failed. " . $error->getMessage() . "\n");
            return 1;
        } catch (Throwable) {
            fwrite($stderr, "$command failed. Check the arguments, key material, OpenSSL support and file permissions. Use --help for usage.\n");
            return 1;
        }
    }
}
