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
    if (!$shared && (substr_count($text, '```') !== count($samples[1]) * 2 || ($path === 'README.md' && $samples[1] === []))) {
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
foreach (['README.md', ...glob('docs/*.md'), ...glob('docs/guides/*.md')] as $path) {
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

$examples = [...glob('examples/*.php'), ...glob('examples/*/index.php')];
foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator('src')) as $file) {
    if ($file->getExtension() !== 'php') {
        continue;
    }
    preg_match_all('/@example\s+(\S+)/', file_get_contents($file->getPathname()), $matches);
    foreach ($matches[1] as $example) {
        if (!in_array($example, $examples, true)) {
            throw new LogicException("Unknown API example $example");
        }
    }
}
foreach ($examples as $example) {
    if (str_ends_with($example, 'Test.php')) {
        continue; // The consumer job runs these with PHPUnit.
    }
    (static function (string $example): void {
        require __DIR__ . "/../$example";
    })($example);
}
