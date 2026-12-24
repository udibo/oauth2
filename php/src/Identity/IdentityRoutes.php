<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Psr\Http\Message\{ServerRequestInterface,ResponseInterface,ResponseFactoryInterface,StreamFactoryInterface};
use Psr\Http\Server\{MiddlewareInterface,RequestHandlerInterface};
use Udibo\OAuth2\{OAuth2Error,Secret,Text};
use Udibo\OAuth2\Resource\RequestAuthority;

/**
 * PSR-15 identity endpoints. The application callback checks additional factors and starts a session.
 * @template TUser of IdentityUserInterface
 */
final readonly class IdentityRoutes implements MiddlewareInterface
{
    use RequestAuthority;

    /** @var array<string,string> */
    private array $routes;
    /**
     * Mount before middleware which reads a non-seekable request body.
     * Sign-up and sign-in require onAuthenticated. Verification requires sessionUserId.
     * @param IdentityService<TUser> $service
     * @param null|\Closure(ServerRequestInterface,TUser,IdentityAction):ResponseInterface $onAuthenticated
     * @param null|\Closure(ServerRequestInterface):?string $sessionUserId
     */
    public function __construct(
        private IdentityService $service,
        private ResponseFactoryInterface $responses,
        private StreamFactoryInterface $streams,
        private ?\Closure $onAuthenticated = null,
        private ?\Closure $sessionUserId = null,
        /** Common prefix without a trailing slash. */
        public string $prefix = '',
        /** Paths before applying the common prefix. */
        public IdentityPaths $paths = new IdentityPaths(),
        private IdentityCsrfOptions $csrf = new IdentityCsrfOptions(),
        /** Maximum bytes to read from the request stream. */
        public int $maxBodyBytes = 65536,
    ) {
        if ($prefix !== '') {
            IdentityPaths::check($prefix);
        }
        if (str_ends_with($prefix, '/') || $maxBodyBytes < 1) {
            throw new \InvalidArgumentException('Invalid identity prefix or body limit');
        }
        $routes = [];
        foreach (['signUp' => $paths->signUp,'signIn' => $paths->signIn,'requestPasswordReset' => $paths->requestPasswordReset,'resetPassword' => $paths->resetPassword,'verifyEmail' => $paths->verifyEmail] as $action => $path) {
            if (($action === 'signUp' || $action === 'signIn') && $onAuthenticated === null) {
                continue;
            }
            if ($action === 'verifyEmail' && $sessionUserId === null) {
                continue;
            }
            if (isset($routes[$prefix . $path])) {
                throw new \InvalidArgumentException('Duplicate identity route');
            }
            $routes[$prefix . $path] = $action;
        }
        $this->routes = $routes;
    }
    /** @return list<string> Paths owned by the middleware. */
    public function mountedPaths(): array
    {
        return array_keys($this->routes);
    }
    /** Whether this exact path has a configured endpoint. */
    public function ownsPath(string $path): bool
    {
        return isset($this->routes[$path]);
    }
    /** Delegate unmounted paths and non-POST requests after the origin check. */
    public function process(#[\SensitiveParameter] ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $action = $this->routes[$request->getUri()->getPath()] ?? null;
        if ($action === null) {
            return $handler->handle($request);
        }
        try {
            $this->checkHostSpelling($request);
        } catch (OAuth2Error) {
            return $this->error('invalid_request', 400);
        }
        if (!$this->csrf->accepts($request)) {
            return $this->error('forbidden_origin', 403);
        }
        if ($request->getMethod() !== 'POST') {
            return $handler->handle($request);
        }
        try {
            $body = $this->body($request);
            if ($body === null) {
                return $this->error('invalid_request', 413);
            }
            return $this->answer($action, $request, $body);
        } catch (IdentityError $failure) {
            $response = $this->error($failure->error->value, $failure->error->status());
            $delay = $failure->retryAfterMs;
            return $delay === null ? $response : $response->withHeader('Retry-After', (string) (intdiv($delay, 1000) + ($delay % 1000 === 0 ? 0 : 1)));
        }
    }
    /** @param array<array-key,mixed> $fields */
    private function answer(string $action, #[\SensitiveParameter] ServerRequestInterface $request, #[\SensitiveParameter] array $fields): ResponseInterface
    {
        $password = self::text($fields, 'password');
        $token = self::text($fields, 'token');
        if ($action === 'requestPasswordReset') {
            $this->service->requestPasswordReset(self::text($fields, 'email'));
            return $this->json(200, ['ok' => true]);
        }
        if ($action === 'resetPassword') {
            if ($token === Secret::PLACEHOLDER || $password === Secret::PLACEHOLDER || $this->service->resetPassword(new Secret($token), new Secret($password)) === null) {
                return $this->error('invalid_token', 400);
            }
            return $this->json(200, ['ok' => true]);
        }
        if ($action === 'verifyEmail' && $this->sessionUserId !== null) {
            $userId = ($this->sessionUserId)($request);
            $result = $token === Secret::PLACEHOLDER ? LinkRefusal::Invalid : $this->service->verifyEmail(new Secret($token), $userId);
            return match ($result) {
                LinkRefusal::SignInRequired => $this->error('sign_in_required', 401),
                LinkRefusal::WrongAccount => $this->error('wrong_account', 403),
                LinkRefusal::Expired,LinkRefusal::Invalid => $this->error('token_' . $result->value, 400),
                default => $this->json(200, ['ok' => true,'userId' => $result->userId]),
            };
        }
        if ($this->onAuthenticated === null) {
            throw new \LogicException('Unconfigured identity route');
        }
        if ($action === 'signUp') {
            if ($password === '' || $password === Secret::PLACEHOLDER) {
                return $this->error('invalid_request', 400);
            }
            unset($fields['password']);
            $user = $this->service->signUp($fields, new Secret($password));
            return ($this->onAuthenticated)($request, $user, IdentityAction::SignUp);
        }
        $user = $this->service->signIn(self::text($fields, 'identifier'), new Secret($password === Secret::PLACEHOLDER ? '' : $password));
        if ($user === null) {
            return $this->error('invalid_credentials', 401);
        }
        return ($this->onAuthenticated)($request, $user, IdentityAction::SignIn);
    }
    /** @param array<array-key,mixed> $fields */
    private static function text(#[\SensitiveParameter] array $fields, string $name): string
    {
        $value = $fields[$name] ?? null;
        return is_string($value) ? $value : '';
    }
    /** @return array<array-key,mixed>|null */
    private function body(#[\SensitiveParameter] ServerRequestInterface $request): ?array
    {
        $stream = $request->getBody();
        if ($stream->isSeekable()) {
            $stream->rewind();
        }
        $bytes = '';
        while (true) {
            $chunk = $stream->read(min(8191, $this->maxBodyBytes - strlen($bytes)) + 1);
            if (strlen($bytes) + strlen($chunk) > $this->maxBodyBytes) {
                return null;
            }
            if ($chunk === '') {
                if (!$stream->eof()) {
                    throw new \RuntimeException('Identity request stream stalled');
                }
                break;
            }
            $bytes .= $chunk;
        }
        $type = $request->getHeaderLine('Content-Type');
        $fields = [];
        if (str_contains($type, 'application/json')) {
            $json = json_decode(str_starts_with($bytes, "\xef\xbb\xbf") ? substr($bytes, 3) : $bytes, flags: JSON_INVALID_UTF8_SUBSTITUTE);
            if (!$json instanceof \stdClass) {
                return [];
            }
            foreach (get_object_vars($json) as $name => $value) {

                if ($name === '__proto__') {
                    continue;
                }
                $fields[$name] = $value !== null && in_array($name, ['password','email','identifier','token'], true) ? self::stringValue($value) : $value;
            }
        } elseif (strtolower(trim(explode(';', $type, 2)[0])) === 'application/x-www-form-urlencoded') {
            foreach (Text::form($bytes) as [$name,$value]) {
                if ($name !== '__proto__') {
                    $fields[$name] = $value;
                }
            }
        }
        return $fields;
    }
    private static function stringValue(#[\SensitiveParameter] mixed $value): string
    {
        return match (true) {
            is_string($value) => $value,
            is_int($value) || is_float($value) => self::number((float) $value),
            is_array($value) => implode(',', array_map(self::stringValue(...), $value)),
            is_object($value) => '[object Object]',
            $value === null => '',
            default => json_encode($value, JSON_THROW_ON_ERROR),
        };
    }
    /** Format JSON numbers as ECMAScript strings independently of PHP precision settings. */
    private static function number(#[\SensitiveParameter] float $value): string
    {
        if ($value === 0.0) {
            return '0';
        }
        if ($value < 0) {
            return '-' . self::number(-$value);
        }
        if (!is_finite($value)) {
            return 'Infinity';
        }
        $precision = 1;
        do {
            $text = sprintf('%.*H', $precision++, $value);
        } while ($precision <= 17 && (float) $text !== $value);
        $parts = explode('E', $text);
        if (!isset($parts[1])) {
            return $text;
        }
        $exponent = (int) $parts[1];
        $mantissa = str_ends_with($parts[0], '.0') ? substr($parts[0], 0, -2) : $parts[0];
        if ($exponent >= 21 || $exponent < -6) {
            return $mantissa . 'e' . ($exponent >= 0 ? '+' : '') . $exponent;
        }
        $digits = str_replace('.', '', $mantissa);
        if ($exponent < 0) {
            return '0.' . str_repeat('0', -$exponent - 1) . $digits;
        }
        $point = $exponent + 1;
        return strlen($digits) <= $point ? str_pad($digits, $point, '0') : substr($digits, 0, $point) . '.' . substr($digits, $point);
    }
    private function error(string $code, int $status): ResponseInterface
    {
        return $this->json($status, ['error' => $code]);
    }
    /** @param array<string,string|bool> $data */
    private function json(int $status, array $data): ResponseInterface
    {
        return $this->responses->createResponse($status)->withHeader('Content-Type', 'application/json')->withBody($this->streams->createStream(json_encode($data, JSON_THROW_ON_ERROR)));
    }
}
