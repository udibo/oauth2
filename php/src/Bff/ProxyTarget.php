<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

use Udibo\OAuth2\Client\ClientHttp;
use Udibo\OAuth2\Text;

/** @internal The upstream owns the authority and any query names it configures. */
final readonly class ProxyTarget
{
    public string $origin;
    public string $path;
    /** @var list<array{string,string}> */
    private array $fixed;

    public function __construct(#[\SensitiveParameter] string $base)
    {
        $url = ClientHttp::endpoint(explode('#', $base, 2)[0]);
        [$root, $query] = explode('?', $url, 2) + [1 => ''];
        $path = parse_url($root, PHP_URL_PATH);
        $this->origin = is_string($path) ? substr($root, 0, strlen($root) - strlen($path)) : $root;
        $this->path = is_string($path) ? rtrim($path, '/') : '';
        self::checkPath($this->path);
        $this->fixed = Text::form($query);
    }

    public function resolve(#[\SensitiveParameter] string $url, string $prefix = ''): string
    {
        if (preg_match('/[\x00-\x1f\x7f]/', $url) !== 0) {
            throw new \InvalidArgumentException('proxy path has a control character');
        }
        if (preg_match('~^https?://[^/\\\\?#]+~i', $url, $authority) !== 1) {
            throw new \InvalidArgumentException('invalid inbound URL');
        }
        $target = explode('#', substr($url, strlen($authority[0])), 2)[0];
        [$path, $query] = explode('?', $target, 2) + [1 => ''];
        self::checkPath($path);
        $path = str_replace('\\', '/', $path);
        $prefix = rtrim($prefix, '/');
        if ($path === $prefix || str_starts_with($path, $prefix . '/')) {
            $path = substr($path, strlen($prefix));
        }
        $path = preg_replace_callback('/[^\x21-\x7e]|["#<>?^{}]/', static fn(array $m): string => rawurlencode($m[0]), $path);
        if ($this->fixed !== []) {
            $names = array_column($this->fixed, 0);
            $pairs = array_filter(Text::form($query), static fn(array $pair): bool => !in_array($pair[0], $names, true));
            $encoded = [];
            foreach ([...$pairs,...$this->fixed] as [$name,$value]) {
                $encoded[] = str_replace('%2A', '*', urlencode($name) . '=' . urlencode($value));
            }
            $query = implode('&', $encoded);
        }
        return $this->origin . $this->path . ($path === '' ? '/' : $path) . ($query === '' ? '' : '?' . $query);
    }

    public static function checkPath(string $path): void
    {
        $path = str_replace('\\', '/', $path);
        if (preg_match('~(?:^|/)(?:\.|%2e){1,2}(?:/|$)~i', $path) !== 0) {
            throw new \InvalidArgumentException('proxy path has a dot segment');
        }
        if (preg_match('/%(?![a-fA-F0-9]{2})/', $path) !== 0) {
            throw new \InvalidArgumentException('proxy path segment has a malformed escape sequence');
        }
        for ($i = 0; $i < 3; ++$i) {
            if (!mb_check_encoding($path, 'UTF-8')) {
                throw new \InvalidArgumentException('proxy path segment has a malformed escape sequence');
            }
            if (preg_match('~[\x00-\x1f\x7f]|(?:^|/)\.{1,2}(?:/|;|$)~', str_replace('\\', '/', $path)) !== 0) {
                throw new \InvalidArgumentException('proxy path segment hides a dot segment');
            }
            $path = rawurldecode($path);
        }
    }
}
