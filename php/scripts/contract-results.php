<?php

declare(strict_types=1);

use Symfony\Component\Yaml\Yaml;

require __DIR__ . '/../vendor/autoload.php';

// The shared checker validates the inventory. Verify actual JUnit outcomes too.
$tests = [];
foreach ([...glob('src/Testing/Contract/*.php'), 'tests/MemoryContractConditions.php'] as $file) {
    preg_match_all('~\[contract:([a-z0-9/-]+)\]\s*\*/\s*public function (test\w+)\(~', file_get_contents($file), $matches, PREG_SET_ORDER);
    foreach ($matches as [, $id, $name]) {
        $key = realpath($file) . '#' . $name;
        if (isset($tests[$key]) || in_array($id, $tests, true)) {
            throw new LogicException("Duplicate mapping for $id");
        }
        $tests[$key] = $id;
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
$conditions = $ledger['inapplicable'] ?? Yaml::parseFile('scripts/conditional.yaml')['inapplicable'];
$conditional = array_column($conditions, 'requires', 'id');
$passed = $skipped = [];
$report = simplexml_load_file($argv[1], options: LIBXML_NONET);
foreach ($report->xpath('//testcase') as $test) {
    $key = realpath((string) $test['file']) . '#' . $test['name'];
    $id = $tests[$key] ?? null;
    if ($id === null) {
        continue;
    }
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
