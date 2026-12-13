<?php

declare(strict_types=1);

use Nyholm\Psr7\Factory\Psr17Factory;
use Udibo\OAuth2\Client\{PermissionClient,ClientHttp,CheckResource};
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Yaml\Yaml;
use Udibo\OAuth2\{BasicAuth, ErrorCode, GrantType, NetworkAddress, OAuth2Error, Pkce, RedirectUri, ResourceIndicator, Scope, Secret, Text};

final class VectorsTest extends TestCase
{
    public const FILES = ['basic-auth', 'check-answer', 'error-responses', 'grant-type', 'pkce', 'private-address', 'redirect-uri', 'resource-indicator', 'scope', 'text'];

    public static function vectors(): iterable
    {
        foreach (self::FILES as $name) {
            $data = json_decode(file_get_contents(__DIR__ . "/../../conformance/vectors/$name.json"), false, 512, JSON_THROW_ON_ERROR);
            unset($data->description);
            foreach ($data as $group => $rows) {
                if (!is_array($rows) || $rows === []) {
                    throw new LogicException("Missing rows in $name/$group");
                }
                foreach ($rows as $i => $row) {
                    yield "$name/$group/$i " . ($row->name ?? '') => ["$name/$group", $row];
                }
            }
        }
    }

    private static function isSuffix(string $domain): bool
    {
        $snapshot = file_get_contents(__DIR__ . '/../../typescript/src/server/public-suffix/rules.ts');
        preg_match('/export const PUBLIC_SUFFIX_RULES =\s*(".*");/', $snapshot, $match);
        $rules = array_flip(explode("\n", json_decode($match[1], flags: JSON_THROW_ON_ERROR)));
        return !isset($rules['!' . $domain]) && (!str_contains($domain, '.') || isset($rules[$domain]) || isset($rules['*' . strstr($domain, '.')]));
    }

    #[DataProvider('vectors')]
    public function testVector(string $group, stdClass $row): void
    {
        switch ($group) {
            case 'basic-auth/parse':
                $auth = BasicAuth::parse($row->header);
                self::assertSame($row->credentials?->name, $auth?->clientId);
                self::assertSame($row->credentials?->pass, $auth?->secret->expose());
                break;
            case 'basic-auth/encode':
                $auth = new BasicAuth($row->client_id, new Secret($row->client_secret));
                self::assertSame($row->header, $auth->encode()->expose());
                break;
            case 'pkce/challenges':
                self::assertSame('S256', $row->method);
                self::assertSame($row->challenge, Pkce::challenge(new Secret($row->verifier)));
                self::assertTrue(Pkce::verify($row->verifier, $row->challenge));
                break;
            case 'pkce/verifiers':
                self::assertSame($row->valid, Pkce::valid($row->verifier));
                self::assertSame($row->valid, Pkce::validChallenge($row->verifier));
                break;
            case 'scope/cases':
                if ($row->tokens === null) {
                    $this->expectException(InvalidArgumentException::class);
                }
                $scope = new Scope($row->input);
                self::assertSame($row->tokens, $scope->tokens);
                self::assertSame(implode(' ', $row->tokens), $scope->jsonSerialize());
                break;
            case 'grant-type/cases':
                if (!$row->valid) {
                    $this->expectException(InvalidArgumentException::class);
                }
                $grant = GrantType::parse($row->value);
                self::assertSame($row->known, $grant instanceof GrantType);
                self::assertSame($row->value, $grant->value);
                break;
            case 'text/emailFold':
                self::assertSame($row->output, Text::emailKey($row->input));
                break;
            case 'text/identifiers':
                self::assertSame(['kind' => $row->kind, 'value' => $row->value], Text::identifier($row->input));
                break;
            case 'text/nonNegativeInteger':
                self::assertSame($row->value, Text::nonNegativeInteger($row->input));
                break;
            case 'text/formDecode':
                self::assertSame($row->pairs, Text::form($row->body));
                break;
            case 'private-address/cases':
                $ip = NetworkAddress::normalize(parse_url($row->url, PHP_URL_HOST));
                self::assertSame(inet_pton($row->address), inet_pton($ip));
                self::assertSame($row->public, NetworkAddress::isPublic($ip));
                break;
            case 'redirect-uri/cases':
                self::assertSame($row->match, RedirectUri::match($row->registered, $row->redirect_uri, $row->public_suffix_list ? self::isSuffix(...) : null));
                break;
            case 'resource-indicator/cases':
                self::assertSame($row->valid, ResourceIndicator::valid($row->value));
                break;
            case 'error-responses/cases':
                $error = new OAuth2Error(ErrorCode::from($row->code), $row->message ?? null, $row->error_uri ?? null, extensions: $row->extensions ?? []);
                $factory = new Psr17Factory();
                foreach (['oauth2' => $error->toOAuthResponse($factory, $factory), 'problem_details' => $error->toResponse($factory, $factory)] as $key => $response) {
                    self::assertSame($row->status, $response->getStatusCode());
                    self::assertSame($row->{$key}->content_type, $response->getHeaderLine('Content-Type'));
                    self::assertEquals($row->{$key}->body, json_decode((string) $response->getBody(), flags: JSON_THROW_ON_ERROR));
                }
                break;
            case 'check-answer/cases':
                try {
                    $transport = $this->createStub(\Psr\Http\Client\ClientInterface::class);
                    $transport->method('sendRequest')->willReturn(new \Nyholm\Psr7\Response(200, [], json_encode($row->answer, JSON_THROW_ON_ERROR)));
                    $factory = new Psr17Factory();
                    $client = new PermissionClient(new ClientHttp($transport, $factory, $factory), 'https://service.example/check');
                    $resource = $row->resource === null ? null : new CheckResource($row->resource->type, $row->resource->id);
                    $decision = $client->checkPermissions(new Secret('fixture'), $row->permissions, $resource);
                    $result = (object) ['subject' => $decision->subject,'resource' => $decision->resource === null ? null : (object) (array) $decision->resource,'results' => $decision->results()];
                    foreach ($row->permissions as $name) {
                        self::assertSame($row->result->results->{$name}, $decision->allowed($name));
                    }
                    self::assertTrue($row->accepted);
                    self::assertEquals($row->result, $result);
                } catch (OAuth2Error $error) {
                    self::assertFalse($row->accepted);
                    self::assertTrue($error->upstream);
                    self::assertSame(ErrorCode::ServerError, $error->error);
                }
                break;
            default:
                self::fail("Unexpected vector group $group");
        }
    }

    public function testScopeSpec(): void
    {
        foreach (Yaml::parseFile('../spec/scope.yaml')['cases'] as $case) {
            $granted = isset($case['granted']) ? new Scope($case['granted']) : null;
            $policy = $case['predicate'] === 'always' ? static fn() => true : null;
            self::assertSame($case['satisfied'], (new Scope($case['required']))->satisfiedBy($granted, $policy));
        }
    }

    public function testErrorSpec(): void
    {
        $errors = Yaml::parseFile('../spec/errors.yaml')['errors'];
        self::assertCount(count($errors), ErrorCode::cases());
        foreach ($errors as $row) {
            $error = new OAuth2Error(ErrorCode::from($row['code']));
            self::assertSame($row['default_description'], $error->detail);
            self::assertSame($row['status'], $error->status);
            self::assertSame($row['title'], $error->title);
            self::assertSame($row['bearer_challenge'], $error->error->metadata()['bearer']);
            self::assertSame($row['dpop_challenge'], $error->error->metadata()['dpop']);
        }
    }
}
