<?php

declare(strict_types=1);

use Nyholm\Psr7\{Factory\Psr17Factory,Response,ServerRequest};
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\{RequestInterface,ResponseInterface};
use Udibo\OAuth2\Client\ClientHttp;
use Udibo\OAuth2\Resource\{JwksTokenReader,ResourceServer,TokenProjection};
use Udibo\OAuth2\Crypto\SigningKey;
use Udibo\OAuth2\Crypto\VerificationKey;
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Testing\ManualClock;

require __DIR__ . '/../vendor/autoload.php';

$input = json_decode(stream_get_contents(STDIN), flags: JSON_THROW_ON_ERROR);
$clock = new ManualClock(new DateTimeImmutable('@' . $input->now));
$key = new VerificationKey($input->public, $input->public->alg);
if (json_encode($key->verify(new Secret($input->token), $clock)) !== json_encode($input->claims)) {
    throw new RuntimeException('PHP rejected TypeScript signature');
}
$transport = new class ($input->public) implements ClientInterface {
    public function __construct(private readonly stdClass $public) {}
    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        if ((string) $request->getUri() !== 'https://as.example/keys') {
            throw new RuntimeException('Unexpected key source');
        }
        return new Response(200, [], json_encode(['keys' => [$this->public]], JSON_THROW_ON_ERROR));
    }
};
$factory = new Psr17Factory();
$http = new ClientHttp($transport, $factory, $factory, 5000);
$reader = new JwksTokenReader($http, $clock, $input->claims->iss, $input->claims->aud, 'https://as.example/keys', TokenProjection::standard());
$server = new ResourceServer($reader, $clock, $factory, $factory);
$context = $server->authenticate(new ServerRequest('GET', $input->claims->aud, ['Authorization' => 'Bearer ' . $input->access]));
if (json_encode($context->token->claims) !== json_encode($input->claims)) {
    throw new RuntimeException('TypeScript access claims were not preserved');
}
echo (new SigningKey($input->private))->sign($input->claims)->expose();
