<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Cli;

use Udibo\OAuth2\{Secret,SigningAlgorithm};
use Udibo\OAuth2\Crypto\SigningKey;
use Psr\Clock\ClockInterface;

/** @internal CLI signing-key operations. Private material goes only to an explicitly selected destination. */
final class KeyCommand
{
    /**
     * @param list<string> $args
     * @param \Closure(Secret):void $output
     * @param \Closure(string):void $report
     */
    public static function run(string $action, #[\SensitiveParameter] array $args, \Closure $output, \Closure $report, ClockInterface $clock): void
    {
        $options = [];
        while ($args !== []) {
            [$flag,$inline] = explode('=', array_shift($args), 2) + [1 => null];
            if (isset($options[$flag])) {
                throw new \InvalidArgumentException('Repeated option');
            }
            if ($flag === '--stdout' && $inline === null && $action === 'rotate') {
                $options[$flag] = 'yes';
                continue;
            }
            if (!in_array($flag, $action === 'rotate' ? ['--keys','--out','--token-lifetime','--alg'] : ['--alg'], true)) {
                throw new \InvalidArgumentException('Unknown signing key option');
            }
            $value = $inline ?? array_shift($args);
            if ($value === null || $value === '' || str_starts_with($value, '--')) {
                throw new \InvalidArgumentException('Option requires a value');
            }
            $options[$flag] = $value;
        }
        $alg = isset($options['--alg']) ? (SigningAlgorithm::tryFrom($options['--alg']) ?? throw new \InvalidArgumentException('Unknown signing algorithm')) : null;
        if ($action === 'keygen') {
            $key = SigningKey::generate($alg ?? SigningAlgorithm::ES256);
            $output($key->export());
            $report("Generated $key->algorithm signing key (kid $key->kid). " . 'Store the private JWK from stdout as OIDC_SIGNING_KEY. Never commit it or write it to logs.');
            return;
        }
        $lifetime = $options['--token-lifetime'] ?? '';
        if (!isset($options['--keys']) || (!isset($options['--stdout']) && !isset($options['--out'])) || preg_match('/^[1-9][0-9]*$/D', $lifetime) !== 1 || (int) $lifetime > 315360000) {
            throw new \InvalidArgumentException('Expected --keys, a positive --token-lifetime up to ten years and --out or --stdout');
        }
        $path = $options['--keys'];
        if (str_contains($path, '://') || !is_file($path)) {
            throw new \InvalidArgumentException('Expected a local key set file');
        }
        $raw = @file_get_contents($path, false, null, 0, 1048577);
        if ($raw === false || strlen($raw) > 1048576) {
            throw new \InvalidArgumentException('Key set unavailable or over one MiB');
        }
        $data = json_decode($raw, depth: 16, flags: JSON_THROW_ON_ERROR);
        $current = $data instanceof \stdClass && property_exists($data, 'current') ? $data->current : $data;
        $previous = $data instanceof \stdClass && property_exists($data, 'previous') ? $data->previous : [];
        if (!is_array($current)) {
            $current = [$current];
        }
        if ($current === [] || !is_array($previous)) {
            throw new \InvalidArgumentException('Expected a nonempty key set');
        }
        $position = null;
        $old = '';
        foreach ([...$current,...$previous] as $i => $jwk) {
            if (!$jwk instanceof \stdClass) {
                throw new \InvalidArgumentException('Expected a JWK object');
            }
            if ($i >= count($current)) {
                continue;
            }
            if (!is_string($jwk->d ?? $jwk->priv ?? null)) {
                throw new \InvalidArgumentException('Expected private current keys');
            }
            $name = $jwk->alg ?? match ($jwk->kty ?? null) {
                'RSA' => 'RS256','EC' => ($jwk->crv ?? null) === 'P-256' ? 'ES256' : null,default => null,
            };
            if (!is_string($name) || $name === '') {
                throw new \InvalidArgumentException('Missing signing algorithm');
            }
            if ($position === null && ($alg === null || $name === $alg->value)) {
                $position = $i;
                $alg = SigningAlgorithm::from($name);
                $old = (new SigningKey($jwk))->kid;
            }
        }
        if ($position === null || $alg === null) {
            throw new \InvalidArgumentException('No matching current key');
        }
        array_unshift($previous, $current[$position]);
        $new = SigningKey::generate($alg);
        $current[$position] = json_decode($new->export()->expose(), flags: JSON_THROW_ON_ERROR);
        $contents = new Secret(json_encode(['current' => $current,'previous' => $previous], JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        if (isset($options['--stdout'])) {
            $output($contents);
        }
        if (isset($options['--out'])) {
            if (self::write($options['--out'], $contents)) {
                $report('Private replacement changed owner, group or permissions. Check service access.');
            }
        }
        $remove = $clock->now()->setTimezone(new \DateTimeZone('UTC'))->add(new \DateInterval('PT' . ((int) $lifetime + 300) . 'S'))->format('Y-m-d\TH:i:s.v\Z');
        $old = preg_match('/^[A-Za-z0-9._-]{1,128}$/D', $old) === 1 ? $old : '[omitted]';
        $report("Rotated " . $alg->value . ". New kid $new->kid replaces $old. Keep the previous key for the token lifetime plus five minutes after the last signer switches. Earliest removal if deployed now is $remove.");
    }
    private static function write(string $path, #[\SensitiveParameter] Secret $contents): bool
    {
        if (str_contains($path, '://') || is_link($path) || (file_exists($path) && !is_file($path))) {
            throw new \InvalidArgumentException('Expected a regular output file');
        }
        $before = @stat($path);
        $dir = realpath(dirname($path));
        if ($dir === false) {
            throw new \RuntimeException('Output directory unavailable');
        }
        $tmp = $dir . DIRECTORY_SEPARATOR . '.oidc-' . bin2hex(random_bytes(16));
        $stream = @fopen($tmp, 'xb');
        if ($stream === false) {
            throw new \RuntimeException('Could not create private output');
        }
        try {
            try {
                if (!chmod($tmp, 0600)) {
                    throw new \RuntimeException('Could not secure private output');
                }
                $bytes = $contents->expose() . "\n";
                if (fwrite($stream, $bytes) !== strlen($bytes) || !fflush($stream) || !fsync($stream)) {
                    throw new \RuntimeException('Incomplete key set write');
                }
            } finally {
                fclose($stream);
            }
            clearstatcache(true, $path);
            if (is_link($path) || (file_exists($path) && !is_file($path)) || !@rename($tmp, $path)) {
                throw new \RuntimeException('Could not replace output file');
            }
        } finally {
            if (is_file($tmp)) {
                unlink($tmp);
            }
        }
        clearstatcache(true, $path);
        $after = stat($path);
        return $before !== false && $after !== false && ($before['uid'] !== $after['uid'] || $before['gid'] !== $after['gid'] || ($before['mode'] & 07777) !== ($after['mode'] & 07777));
    }
}
