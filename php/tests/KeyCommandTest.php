<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Cli\KeyCommand;
use Udibo\OAuth2\{SigningAlgorithm,Secret};
use Udibo\OAuth2\Crypto\SigningKey;
use Udibo\OAuth2\Server\SigningKeys;
use Udibo\OAuth2\Testing\ManualClock;

final class KeyCommandTest extends TestCase
{
    private string $dir;
    private array $messages = [];
    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/keys-' . bin2hex(random_bytes(10));
        mkdir($this->dir, 0700);
    }
    protected function tearDown(): void
    {
        foreach (glob($this->dir . '/*') as $entry) {
            unlink($entry);
        }
        rmdir($this->dir);
    }
    private function command(string $action, array $args): ?Secret
    {
        $result = null;
        KeyCommand::run($action, $args, static function (#[SensitiveParameter] Secret $key) use (&$result) {
            $result = $key;
        }, function (string $line) {
            $this->messages[] = $line;
        }, new ManualClock(new DateTimeImmutable('@0')));
        return $result;
    }
    public function testGeneratedKeyTypes(): void
    {
        foreach (SigningAlgorithm::cases() as $alg) {
            if (str_starts_with($alg->value, 'ML-DSA') && (PHP_VERSION_ID < 80400 || OPENSSL_VERSION_NUMBER < 0x30500000)) {
                try {
                    SigningKey::generate($alg);
                    self::fail();
                } catch (InvalidArgumentException) {
                    $this->addToAssertionCount(1);
                }
                continue;
            }
            $generated = SigningKey::generate($alg);
            self::assertMatchesRegularExpression('/^[a-f0-9-]{14}4[a-f0-9]{3}-[89ab][a-f0-9-]{16}$/D', $generated->kid);
            self::assertSame($alg->value, $generated->algorithm);
            $public = $generated->publicJwk();
            self::assertFalse(isset($public->d) || isset($public->priv));
            $private = json_decode($generated->export()->expose(), flags: JSON_THROW_ON_ERROR);
            $copy = new SigningKey($private);
            self::assertEquals($public, $copy->publicJwk());
            self::assertSame(Secret::PLACEHOLDER, (string) $copy->export());
            $public->kid = 'modified';
            self::assertSame($generated->kid, (new SigningKeys([$generated]))->publicKeys()[0]->kid);
        }
        $this->expectException(InvalidArgumentException::class);
        new SigningKeys([SigningKey::generate(),SigningKey::generate()]);
    }
    public function testRotatePrivateFileInPlace(): void
    {
        $path = $this->dir . '/jwk';
        $jwk = json_decode($this->command('keygen', ['--alg=ES256'])->expose());
        unset($jwk->alg,$jwk->kid);
        file_put_contents($path, json_encode($jwk));
        chmod($path, 0640);
        $args = ['--keys',$path,'--token-lifetime','60','--out',$path];
        self::assertNull($this->command('rotate', $args));
        self::assertSame(0600, fileperms($path) & 0777);
        $rotated = json_decode(file_get_contents($path));
        self::assertEquals([$jwk], $rotated->previous);
        $ring = new SigningKeys($rotated->current, $rotated->previous);
        self::assertCount(2, $ring->publicKeys());
        self::assertSame((new SigningKey($jwk))->kid, $ring->publicKeys()[1]->kid);
        $next = $this->command('rotate', [...$args,'--stdout','--alg','ES256']);
        self::assertEquals(file_get_contents($path), $next->expose() . "\n");
        self::assertCount(2, json_decode($next->expose())->previous);
        $messages = implode("\n", $this->messages);
        self::assertStringContainsString('1970-01-01T00:06:00.000Z', $messages);
        self::assertStringNotContainsString($jwk->d, $messages);
        self::assertStringContainsString('permissions', $messages);
    }
    public function testRefuseInvalidCliFiles(): void
    {
        $path = $this->dir . '/keys';
        $args = ['--keys',$path,'--token-lifetime=1','--stdout'];
        foreach (['[]','[null]','{"current":[]}','{"kty":"EC"}','{"d":"x"}',str_repeat('x', 1048577)] as $bad) {
            file_put_contents($path, $bad);
            try {
                $this->command('rotate', $args);
                self::fail();
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
        $original = SigningKey::generate()->export()->expose();
        file_put_contents($path, $original);
        symlink($path, $this->dir . '/link');
        foreach ([[],['--alg'],['--bad'],['--stdout','--stdout'],['--keys','php://input','--token-lifetime=1','--stdout'],[...$args,'--alg=RS256'],[...$args,'--out',$this->dir],[...$args,'--out',$this->dir . '/link'],[...$args,'--out',$this->dir . '/missing/output']] as $flags) {
            try {
                $this->command('rotate', $flags);
                self::fail();
            } catch (InvalidArgumentException|RuntimeException) {
                $this->addToAssertionCount(1);
            }
        }
        self::assertSame($original, file_get_contents($path));
    }
    public function testEntryPoint(): void
    {
        foreach ([['--version'],['-V'],['oidc','rotate','--help'],['oidc','keygen','--help'],['-h'],[],['oidc','keygen','--alg','private-input']] as $args) {
            $process = proc_open([PHP_BINARY,__DIR__ . '/../bin/udibo-oauth2',...$args], [1 => ['pipe','w'],2 => ['pipe','w']], $pipes);
            $output = stream_get_contents($pipes[1]);
            $error = stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            $fail = $args === [] || in_array('private-input', $args, true);
            self::assertSame($fail ? 1 : 0, proc_close($process));
            self::assertStringNotContainsString('private-input', $error);
            self::assertSame($fail, $output === '');
        }
    }
}
