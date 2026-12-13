<?php

declare(strict_types=1);

use Symfony\Component\Yaml\Yaml;

require __DIR__ . '/../vendor/autoload.php';
require __DIR__ . '/../tests/VectorsTest.php';

$active = array_map(static fn($v) => "$v.json", [...VectorsTest::FILES, 'bff-auth-request-cookie', 'bff-cookie-header', 'bff-proxy-url', 'bff-session-cookie', 'seal', 'jws', 'jwk-thumbprint', 'pbkdf2', 'phc', 'totp', 'recovery-codes', 'passkey-authenticator-data', 'passkey-ceremonies','legacy-password-hashes']);
$pending = [];
foreach (['../spec/*.yaml', '../conformance/vectors/*.json'] as $pattern) {
    foreach (glob($pattern) as $path) {
        $file = basename($path);
        if (str_ends_with($file, '.yaml')) {
            Yaml::parseFile($path);
        } else {
            json_decode(file_get_contents($path), flags: JSON_THROW_ON_ERROR);
        }
        if (!in_array($file, $active, true) && !in_array($file, ['scope.yaml', 'expiry.yaml', 'endpoints.yaml', 'exchange.yaml', 'metadata.yaml', 'passkeys.yaml'], true)) {
            $pending[] = $file;
        }
    }
}
$document = "# Vector and specification coverage\n\nRegenerate with `php scripts/inventory.php --write`. Every file is parsed in CI.\n\n## Replayed\n\n";
foreach ([...$active, 'scope.yaml', 'expiry.yaml', 'endpoints.yaml', 'exchange.yaml', 'metadata.yaml', 'passkeys.yaml'] as $file) {
    $document .= "- `$file`\n";
}
$document .= "\n## Pending or partially covered under [#688](https://github.com/udibo/oauth2/issues/688)\n\n";
foreach ($pending as $file) {
    $document .= "- `$file`\n";
}
if (in_array('--write', $argv, true)) {
    file_put_contents('VECTORS.md', $document);
}
if ($document !== file_get_contents('VECTORS.md')) {
    throw new LogicException('Vector inventory changed');
}
$contracts = [];
foreach (glob('../conformance/contracts/*.yaml') as $path) {
    foreach (Yaml::parseFile($path)['cases'] as $case) {
        $contracts[] = $case['id'];
    }
}
$untested = Yaml::parseFile('../conformance/contracts/untested/php.yaml')['ids'];
sort($contracts);
$tagged = [];
foreach ([...glob('src/Testing/Contract/*.php'), 'tests/MemoryContractConditions.php'] as $file) {
    preg_match_all('/\[contract:([a-z0-9\/-]+)\]/', file_get_contents($file), $matches);
    array_push($tagged, ...$matches[1]);
}
if (count(array_unique($tagged)) !== count($tagged)) {
    throw new LogicException('Contract IDs must have unique tests');
}
$untested = array_unique([...$untested, ...$tagged]);
sort($untested);
if ($contracts !== $untested) {
    throw new LogicException('Check PHP contract inventory against the pending ledger');
}
