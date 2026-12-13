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
$code = file_get_contents('README.md');
if (!preg_match_all('/^```php\R(.*?)^```/ms', $code, $samples)) {
    throw new LogicException('Missing sample');
}
foreach ($samples[1] as $sample) {
    $file = tempnam(sys_get_temp_dir(), 'example');
    try {
        file_put_contents($file, $sample);
        require $file;
    } finally {
        unlink($file);
    }
}
require __DIR__ . '/../examples/resource.php';
require __DIR__ . '/../examples/authorization-server.php';
require __DIR__ . '/../examples/bff.php';
require __DIR__ . '/../examples/testing.php';
