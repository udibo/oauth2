<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Symfony;

use Symfony\Component\HttpFoundation\{Request,Response};
use Symfony\Component\HttpFoundation\Exception\RequestExceptionInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Http\Authenticator\AbstractAuthenticator;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\{Passport,SelfValidatingPassport};
use Udibo\OAuth2\Bridge\HttpFoundationBridge;
use Udibo\OAuth2\Resource\{AuthenticatedContext,ResourceServer};

/** Require OAuth credentials on a dedicated stateless API firewall. */
final class ResourceAuthenticator extends AbstractAuthenticator
{
    /** @param ResourceServer<*,*> $resource Application's token verifier. */
    public function __construct(private readonly ResourceServer $resource, private readonly HttpFoundationBridge $bridge) {}

    /** Missing credentials also go through the verifier for the proper challenge. */
    public function supports(#[\SensitiveParameter] Request $request): bool
    {
        return true;
    }

    /** Attach the verified AuthenticatedContext to the request and identify the user or client. */
    public function authenticate(#[\SensitiveParameter] Request $request): Passport
    {
        $request->attributes->remove(AuthenticatedContext::class);
        try {
            $message = $this->bridge->request($request);
        } catch (\InvalidArgumentException|RequestExceptionInterface) {
            throw new ResourceRefusal(new Response('', 400, ['Cache-Control' => 'no-store']));
        }
        try {
            $context = $this->resource->authenticate($message);
            $token = $context->token;
            $id = $token->user === null ? 'client:' . $token->client->registration()->id : 'user:' . $token->user->id();
            if (strlen($id) > UserBadge::MAX_USERNAME_LENGTH) {
                $id = 'sha256:' . hash('sha256', $id);
            }
            $passport = new SelfValidatingPassport(new UserBadge($id, static fn(): ResourcePrincipal => new ResourcePrincipal($id)));
        } catch (\Throwable $error) {
            throw new ResourceRefusal($this->bridge->response($this->resource->refuse($error)));
        } finally {
            // HttpFoundation owns the input resource shared by the PSR bridge.
            $message->getBody()->detach();
        }
        $request->attributes->set(AuthenticatedContext::class, $context);
        return $passport;
    }

    /** Continue to the protected controller. */
    public function onAuthenticationSuccess(#[\SensitiveParameter] Request $request, #[\SensitiveParameter] TokenInterface $token, string $firewallName): ?Response
    {
        return null;
    }

    /** Preserve the verifier's challenge and discard context on any firewall failure. */
    public function onAuthenticationFailure(#[\SensitiveParameter] Request $request, #[\SensitiveParameter] AuthenticationException $exception): Response
    {
        $request->attributes->remove(AuthenticatedContext::class);
        return $exception instanceof ResourceRefusal ? $exception->response : new Response('', 403, ['Cache-Control' => 'no-store']);
    }
}
