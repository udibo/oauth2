<?php

declare(strict_types=1);

use Nyholm\Psr7\{Factory\Psr17Factory,ServerRequest};
use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{ClientRegistration,Secret,GrantType};
use Udibo\OAuth2\Client\CheckResource;
use Udibo\OAuth2\Testing\{FakeTenant,ManualClock};

final class TenantSuiteTest extends TestCase
{
    public function testHostedServiceContract(): void
    {
        $tenant = new FakeTenant('https://tenant.example', new Psr17Factory(), new ManualClock(new DateTimeImmutable('now')));
        $dir = sys_get_temp_dir() . '/udibo-' . bin2hex(random_bytes(12));
        mkdir($dir, 0700);
        $pipe = $dir . '/socket';
        $listen = stream_socket_server('unix://' . $pipe);
        self::assertIsResource($listen);
        $worker = proc_open(['../typescript/node_modules/.bin/vitest','run','scripts/tenant.test.ts','--reporter=json','--outputFile=' . $dir . '/report.json'], [STDIN,STDERR,STDERR], $pipes, __DIR__ . '/..', ['TENANT_PIPE' => $pipe] + getenv());
        self::assertIsResource($worker);
        try {
            $connection = stream_socket_accept($listen, 12);
            self::assertIsResource($connection);
            stream_set_timeout($connection, 15);
            while (($line = fgets($connection)) !== false) {
                $args = json_decode($line, flags: JSON_THROW_ON_ERROR);
                $op = array_shift($args);
                $value = match ($op) {
                    'fetch' => $this->send($tenant, ...$args),
                    'addClient' => $this->addClient($tenant, $args[0]),
                    'addUser' => $tenant->addUser(...(array) $args[0]),
                    'addOrganization' => $tenant->addOrganization(...(array) $args[0]),
                    'addMember' => $tenant->addMember($args[0], $args[1], ...(array) $args[2]),
                    'removeMember' => $tenant->removeMember(...$args),
                    'signInAs' => $tenant->signInAs($args[0], ...(array) $args[1]),
                    'grant' => $tenant->grant(new CheckResource(...(array) $args[0]->resource), $args[0]->subject->type, $args[0]->subject->id, $args[0]->permissions),
                    'registerResourceType' => $tenant->registerResourceType(...$args),
                    'defineOrganizationRole' => $tenant->defineOrganizationRole(...(array) $args[0]),
                    'deregisterPermission' => $tenant->deregisterPermission(...$args),
                    'linkAccount' => $tenant->linkAccount($args[0], ...(array) $args[1]),
                };
                $out = json_encode($value, JSON_THROW_ON_ERROR) . "\n";
                self::assertSame(strlen($out), fwrite($connection, $out));
            }
        } finally {
            if (isset($connection) && is_resource($connection)) {
                fclose($connection);
            }
            fclose($listen);
            $status = proc_close($worker);
            $report = $dir . '/report.json';
            if (is_file($report)) {
                $result = json_decode(file_get_contents($report));
                foreach ($result->testResults as $file) {
                    foreach ($file->assertionResults as $test) {
                        if ($test->status !== 'passed') {
                            fwrite(STDERR, $test->title . "\n");
                        }
                    }
                }
                unlink($report);
            }
            unlink($pipe);
            rmdir($dir);
        }
        self::assertSame(0, $status);
        self::assertSame(92, $result->numPassedTests);
    }
    private function addClient(FakeTenant $tenant, stdClass $app): void
    {
        if (!isset($app->grants)) {
            $tenant->addApplication($app->id, $app->redirectUris, isset($app->secret) ? new Secret($app->secret) : null);
            return;
        }
        $tenant->addClient(new ClientRegistration($app->id, array_map(GrantType::from(...), $app->grants), $app->redirectUris ?? []), isset($app->secret) ? new Secret($app->secret) : null, $app->scopes ?? null, $app->machinePermissions ?? []);
    }
    private function send(FakeTenant $tenant, string $method, string $url, stdClass $headers, string $body): array
    {
        $response = $tenant->handle(new ServerRequest($method, $url, (array) $headers, $body));
        return [$response->getStatusCode(),array_map(static fn($values) => implode(', ', $values), $response->getHeaders()),(string) $response->getBody()];
    }
}
