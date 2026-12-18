<?php

declare(strict_types=1);

require __DIR__ . '/../vendor/autoload.php';

$version = json_decode(file_get_contents('composer.json'))->extra->{'release-version'};
$path = 'skills/udibo-oauth2-php/SKILL.md';
$skill = file_get_contents($path);
if (!str_contains($skill, 'version: "' . $version . '"') || !str_contains($skill, "udibo/oauth2:$version")) {
    throw new LogicException('Stale skill version');
}
preg_match_all('/\]\(([^)]+)\)/', $skill, $links);
foreach ($links[1] as $link) {
    if (!is_file(dirname($path) . '/' . $link)) {
        throw new LogicException($link);
    }
}
/** Execute a document in isolation, retaining state for consecutive PHP samples. */
function runGuide(string $path, bool $shared = false): void
{
    $text = file_get_contents($path);
    preg_match_all('/^```php\R(.*?)^```/ms', $text, $samples);
    if (!$shared && (substr_count($text, '```') !== count($samples[1]) * 2 || ((basename($path) === 'README.md' || str_starts_with($path, 'docs/guides/')) && $samples[1] === []))) {
        throw new LogicException("Untested code block in $path");
    }
    if (!$shared) {
        preg_match_all('/\]\(([^)]+)\)/', $text, $targets);
        foreach ($targets[1] as $target) {
            if (!str_starts_with($target, 'https://') && !is_file(dirname($path) . '/' . explode('#', $target, 2)[0])) {
                throw new LogicException("Broken link $target in $path");
            }
        }
    }
    if ($shared && in_array(basename($path), [
        'production-deployment.md', 'deploy-across-environments.md', 'change-signing-algorithms.md',
        'recover-from-partial-failures.md', 'hardening-checklist.md',
    ], true) && $samples[1] === []) {
        throw new LogicException("Missing PHP example in $path");
    }
    foreach ($samples[1] as $sample) {
        if (!str_starts_with($sample, '<?php')) {
            throw new LogicException("Missing PHP opening tag in $path");
        }
        $file = tempnam(sys_get_temp_dir(), 'example');
        try {
            file_put_contents($file, $sample);
            require $file;
        } finally {
            unlink($file);
        }
    }
    if (!$shared) {
        return;
    }
    $clock = new Udibo\OAuth2\Testing\ManualClock(new DateTimeImmutable());
    $key = new Udibo\OAuth2\Secret(random_bytes(32));
    switch (basename($path)) {
        case 'deploy-across-environments.md':
            $factory = new Nyholm\Psr7\Factory\Psr17Factory();
            $transport = new Udibo\OAuth2\Testing\FakeTenant('http://localhost:9000', $factory, $clock);
            $http = new Udibo\OAuth2\Client\ClientHttp($transport, $factory, $factory);
            $backend = $localBff($http, $clock, $factory, $key);
            $request = $factory->createServerRequest('GET', 'http://localhost:8080/auth/session')->withHeader('x-csrf', '1');
            assert($backend->handle($request)->getStatusCode() === 200);
            break;
        case 'production-deployment.md':
            [$sessions, $requests] = $cookieStores($clock, 'reports', $key, new Udibo\OAuth2\Secret(random_bytes(32)));
            assert($sessions instanceof Udibo\OAuth2\Bff\EncryptedCookieSessionStore);
            assert($requests instanceof Udibo\OAuth2\Bff\EncryptedCookieAuthRequestStorage);
            break;
        case 'recover-from-partial-failures.md':
            $db = new PDO('sqlite::memory:');
            foreach (['identity-users', 'identity-sessions'] as $schema) {
                $db->exec(file_get_contents("schema/$schema.sql"));
            }
            $accounts = new Udibo\OAuth2\Store\PdoIdentityUserStore($db, $clock, $key);
            $hasher = new Udibo\OAuth2\Identity\Pbkdf2PasswordHasher();
            $user = $accounts->create(['login' => 'guide'], $hasher->hash(new Udibo\OAuth2\Secret(random_bytes(32))));
            $replacement = $hasher->hash(new Udibo\OAuth2\Secret(random_bytes(32)));
            assert($commitReset($db, $clock, $key, $user->id(), $replacement) === 0);
            assert($accounts->getCredential($user->id())->matches($replacement));
            break;
    }
}

if (ini_get('zend.assertions') !== '1') {
    throw new LogicException('Run with zend.assertions=1');
}
$manifest = json_decode(file_get_contents('../docs/languages.json'), flags: JSON_THROW_ON_ERROR);
$links = file_get_contents('llms.txt');
foreach (['index', ...$manifest->guides] as $slug) {
    $path = "docs/$slug.md";
    if (!is_file($path) || ($slug !== 'index' && !str_contains($links, "($path)"))) {
        throw new LogicException("Missing guide or link to $path");
    }
}
foreach (['README.md', 'laravel/README.md', 'symfony/README.md', ...glob('docs/*.md'), ...glob('docs/guides/*.md')] as $path) {
    runGuide($path);
}
foreach (glob('../docs/*.md') as $operatorGuide) {
    runGuide($operatorGuide, true);
}
foreach (['sign-in', 'check-permissions'] as $name) {
    if (substr_count(file_get_contents('docs/guides/use-udibo.md'), "<!-- sample: $name -->\n```php\n") !== 1) {
        throw new LogicException("Missing or duplicate $name sample");
    }
}

// These long-running examples execute in the loopback job, outside this process.
$webExamples = [];
$runner = file_get_contents("scripts/web-examples.py");
foreach (glob("examples/*/serve.php") as $server) {
    if (!str_contains($runner, $server)) {
        throw new LogicException("Missing loopback test for $server");
    }
    $webExamples[] = $server;
}
$examples = [...glob('examples/*.php'), ...glob('examples/*/index.php')];
foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator('src')) as $file) {
    if ($file->getExtension() !== 'php') {
        continue;
    }
    preg_match_all('/@example\s+(\S+)/', file_get_contents($file->getPathname()), $matches);
    foreach ($matches[1] as $example) {
        if (!in_array($example, [...$examples, ...$webExamples], true)) {
            throw new LogicException("Unknown API example $example");
        }
    }
}
foreach ($examples as $example) {
    if (str_ends_with($example, 'Test.php') || $example === 'examples/web.php') {
        continue; // Consumer and loopback jobs run these separately.
    }
    (static function (string $example): void {
        require __DIR__ . "/../$example";
    })($example);
}
