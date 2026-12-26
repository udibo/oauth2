<?php

declare(strict_types=1);

use Symfony\Component\Yaml\Yaml;

require __DIR__ . '/../vendor/autoload.php';

// The shared checker validates the inventory. Verify actual JUnit outcomes too.
$databaseOnly = ($argv[2] ?? '') === '--database';
$tests = [];
$requiredResults = [];
foreach ([...glob('src/Testing/Contract/*.php'), 'tests/MemoryContractConditions.php'] as $file) {
    preg_match_all('~\[contract:([a-z0-9/-]+)\]\s*\*/\s*public function (test\w+)\(~', file_get_contents($file), $matches, PREG_SET_ORDER);
    foreach ($matches as [, $id, $name]) {
        $key = realpath($file) . '#' . $name;
        if (isset($tests[$key]) || in_array($id, $tests, true)) {
            throw new LogicException("Duplicate mapping for $id");
        }
        $tests[$key] = $id;
        $fixtures = match (basename($file, 'Contract.php')) {
            'MemoryContractConditions.php' => ['MemoryDirectoryTest'],
            'PendingRequestCases.php', 'EmailCodeCases.php' => ['AlternativeStoreTest', 'MemoryDirectoryTest', 'PdoStoreTest'],
            'GrantConcurrency' => ['GrantConcurrencyTest'],
            'TokenGenerator', 'TokenPolicy' => ['TokenPolicyTest'],
            'SingleCodeOtpStore', 'ScopedAuthRequestStorage' => ['AlternativeStoreTest'],
            'CoalescingDiscoveryCache' => ['CoalescingDiscoveryTest'],
            'DiscoveryCache' => ['CoalescingDiscoveryTest', 'MemoryDiscoveryTest', 'PsrDiscoveryTest'],
            'IndependentDiscoveryCache' => ['MemoryDiscoveryTest', 'PsrDiscoveryTest'],
            'DurableAuthRequestStorage' => ['AlternativeStoreTest', 'PdoStoreTest'],
            'DurableTokenStore', 'DurableCodeExchange', 'DurableDeviceCodeExchange' => ['PdoStoreTest'],
            'SessionStore', 'PasskeyChallengeStore', 'DpopReplayStore', 'RateLimitStore' => ['MemoryStoreTest', 'PdoStoreTest'],
            'ClientService', 'UserService', 'TokenReader', 'DeviceCodeExchange', 'DeviceAuthorizationService',
            'CodeExchange', 'DpopAuthorizationCode', 'AuthorizationCodeService', 'TokenStore', 'AuthRequestStorage', 'LockoutStore',
            'OtpStore', 'MfaStore', 'PasskeyStore', 'ListableSessionService', 'RevocableSessionService',
            'TokenFlowStore', 'IdentityUserStore' => ['MemoryDirectoryTest', 'PdoStoreTest'],
            default => throw new LogicException("Declare the required fixtures for $file"),
        };
        foreach ($fixtures as $fixture) {
            if (!$databaseOnly || in_array($fixture, ['PdoStoreTest','GrantConcurrencyTest'], true)) {
                $requiredResults[$fixture . '#' . $id] = true;
            }
        }
    }
}
$cases = [];
foreach (glob('../conformance/contracts/*.yaml') as $file) {
    foreach (Yaml::parseFile($file)['cases'] as $case) {
        $cases[] = $case['id'];
    }
}
$missing = array_diff($cases, $tests);
if ($missing !== [] || array_diff($tests, $cases) !== []) {
    throw new LogicException('Check test mappings for ' . implode(', ', $missing));
}
$ledger = Yaml::parseFile('../conformance/contracts/untested/php.yaml');
if ($ledger['ids'] !== []) {
    throw new LogicException('The complete contract inventory must have an empty pending ledger');
}
$conditions = $ledger['inapplicable'];
$conditional = array_column($conditions, 'requires', 'id');
$passed = $skipped = [];
$report = simplexml_load_file($argv[1], options: LIBXML_NONET);
foreach ($report->xpath('//testcase') as $test) {
    $key = realpath((string) $test['file']) . '#' . $test['name'];
    $id = $tests[$key] ?? null;
    if ($id === null) {
        continue;
    }
    $result = (string) $test['class'] . '#' . $id;
    if (!isset($requiredResults[$result])) {
        throw new LogicException("Unexpected or duplicate contract result $result");
    }
    unset($requiredResults[$result]);
    if (isset($test->failure) || isset($test->error)) {
        throw new LogicException("Failed contract $id");
    }
    if (isset($test->skipped) && isset($conditional[$id])) {
        $skipped[$id] = true;
    } elseif (!isset($test->skipped) && (int) $test['assertions'] > 0 && !isset($conditional[$id])) {
        $passed[$id] = true;
    } else {
        throw new LogicException("Unexpected skip, pass or missing assertions for $id");
    }
}
if ($requiredResults !== []) {
    throw new LogicException('Missing fixture results for ' . implode(', ', array_keys($requiredResults)));
}
if ($databaseOnly) {
    printf("%d database contracts passed.\n", count($passed));
    exit(0);
}
foreach ($conditional as $id => $required) {
    if (!isset($skipped[$id]) || $required === [] || array_diff($required, array_keys($passed)) !== []) {
        throw new LogicException("Unverified condition for $id");
    }
}
$missing = array_diff($cases, array_keys($passed + $skipped));
if ($missing !== []) {
    throw new LogicException('No result for ' . implode(', ', $missing));
}
printf("%d contracts passed, %d conditional skips verified.\n", count($passed), count($skipped));

$tenantCases = [];
foreach ($report->xpath('//testcase[@class="TenantContractTest"]') as $test) {
    $name = (string) $test['name'];
    if (!str_starts_with($name, 'testTenant') || isset($test->failure) || isset($test->error)
        || isset($test->skipped) || (int) $test['assertions'] < 1 || isset($tenantCases[$name])) {
        throw new LogicException("Unexpected tenant case result for $name");
    }
    $tenantCases[$name] = true;
}
if (count($tenantCases) !== 92) {
    throw new LogicException('Expected all 92 tenant cases to pass');
}
echo "92 tenant cases passed.\n";
