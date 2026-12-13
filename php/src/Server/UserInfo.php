<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Server;

use Psr\Http\Message\{ResponseFactoryInterface,ResponseInterface,ServerRequestInterface,StreamFactoryInterface};
use Psr\Http\Server\RequestHandlerInterface;
use Udibo\OAuth2\{ClientInterface,ErrorCode,OAuth2Error,UserInterface};
use Udibo\OAuth2\Resource\AuthenticatedContext;

/**
 * @internal UserInfo handler behind the openid scope middleware.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 */
final readonly class UserInfo implements RequestHandlerInterface
{
    /** @param ServerServices<TClient,TUser> $services */
    public function __construct(private ServerServices $services, private ResponseFactoryInterface $responses, private StreamFactoryInterface $streams) {}

    public function handle(#[\SensitiveParameter] ServerRequestInterface $request): ResponseInterface
    {
        /** @var AuthenticatedContext<TClient,TUser> $context */
        $context = $request->getAttribute(AuthenticatedContext::class);
        $token = $context->token;
        if ($token->user === null || $token->scope === null) {
            throw new OAuth2Error(ErrorCode::InvalidToken);
        }
        $data = ['sub' => $token->user->id()];
        if ($this->services->claims !== null) {
            $data += (array) ($this->services->claims)($token->user, $token->scope);
        }
        unset($data['act']);
        if ($token->actor !== null) {
            $data['act'] = JwtTokenGenerator::actor($token->actor);
        }
        return $this->responses->createResponse()->withHeader('Cache-Control', 'no-store')->withHeader('Content-Type', 'application/json;charset=UTF-8')
            ->withBody($this->streams->createStream(json_encode($data, JSON_THROW_ON_ERROR)));
    }
}
