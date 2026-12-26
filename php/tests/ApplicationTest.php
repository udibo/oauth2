<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Cli\Application;

final class ApplicationTest extends TestCase
{
    private function invoke(#[SensitiveParameter] array $args, int $status = 0, ?Closure $loop = null): string
    {
        $out = fopen('php://memory', 'w+');
        $err = fopen('php://memory', 'w+');
        try {
            $actual = Application::run($args, $out, $err, $loop ?? static function (): void {});
            self::assertSame($status, $actual);
            $diagnostics = stream_get_contents($err, offset: 0);
            self::assertStringNotContainsString('private-marker', $diagnostics);
            self::assertStringNotContainsString('"d":', $diagnostics);
            return stream_get_contents($out, offset: 0);
        } finally {
            fclose($out);
            fclose($err);
        }
    }

    public function testConsoleStreams(): void
    {
        self::assertStringStartsWith('udibo-oauth2 ', $this->invoke(['-V']));
        self::assertStringContainsString('Usage:', $this->invoke(['-h']));
        self::assertStringContainsString('--alg', $this->invoke(['oidc','keygen','--help']));
        $this->invoke([], 1);
        $this->invoke(['oidc','keygen','--invalid'], 1);
        $key = $this->invoke(['oidc','keygen']);
        self::assertSame('ES256', json_decode($key, flags: JSON_THROW_ON_ERROR)->alg);
        $path = tempnam(sys_get_temp_dir(), 'keyset');
        try {
            file_put_contents($path, $key);
            $this->invoke(['oidc','rotate','--keys',$path,'--stdout','--token-lifetime','120']);
        } finally {
            unlink($path);
        }
    }

    public function testDevelopmentListener(): void
    {
        $base = ['idp','dev','--port','0'];
        foreach ([['--port','0'],['--unsupported'],['--config','php://memory'],['--hostname','0.0.0.0'],['--admin-token','private-marker'],['--issuer','invalid']] as $flags) {
            $this->invoke([...$base,...$flags], 1);
        }
        $this->invoke(['idp','dev','--port','65536','--unsafe-remote-access'], 1);
        $path = tempnam(sys_get_temp_dir(), 'provider');
        try {
            file_put_contents($path, '{}');
            $output = $this->invoke([...$base,'--hostname','localhost','--config',$path]);
            self::assertStringContainsString('ID token algorithms: ES256, RS256 (default ES256, client option idTokenSignedResponseAlg)', $output);
            self::assertStringContainsString('Listening on http://127.0.0.1:', $output);
            $this->invoke([...$base,'--hostname','[::1]'], 1, static function (): never {
                throw new RuntimeException('private-marker');
            });
        } finally {
            unlink($path);
        }
    }
}
