<?php

declare(strict_types=1);

return (new PhpCsFixer\Config())->setRules(['@PER-CS' => true])
    ->setFinder(PhpCsFixer\Finder::create()->in([__DIR__ . '/src', __DIR__ . '/tests', __DIR__ . '/scripts', __DIR__ . '/conformance', __DIR__ . '/examples', __DIR__ . '/laravel', __DIR__ . '/symfony']));
