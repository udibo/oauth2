<?php

declare(strict_types=1);

require __DIR__ . '/../vendor/autoload.php';

$names = [];
foreach (['symfony/src' => 'Symfony\\', 'src' => '', 'laravel/src' => 'Laravel\\'] as $root => $prefix) {
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root)) as $file) {
        if ($file->getExtension() !== 'php') {
            continue;
        }
        $name = $prefix . str_replace('/', '\\', substr($file->getPathname(), strlen($root) + 1, -4));
        $class = new ReflectionClass('Udibo\\OAuth2\\' . $name);
        $doc = $class->getDocComment() ?: throw new LogicException($name);
        if (str_contains($doc, '@internal')) {
            continue;
        }
        $names[] = $name;
        $members = [...$class->getProperties(ReflectionProperty::IS_PUBLIC),
            ...$class->getMethods(ReflectionMethod::IS_PUBLIC), ...$class->getReflectionConstants(ReflectionClassConstant::IS_PUBLIC)];
        foreach ($members as $member) {
            if ($member->class !== $class->name || ($class->isEnum() && in_array($member->name, ['name','value','cases','from','tryFrom'], true))) {
                continue;
            }
            if (!$member->getDocComment()) {
                throw new LogicException("Missing documentation on $name::$member->name");
            }
            $names[] = $name . '::' . $member->name;
        }
    }
}
echo json_encode($names, JSON_THROW_ON_ERROR);
