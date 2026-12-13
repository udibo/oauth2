<?php

declare(strict_types=1);

use PhpParser\Node;
use PhpParser\NodeFinder;
use PhpParser\ParserFactory;

require __DIR__ . '/../vendor/autoload.php';

$parser = (new ParserFactory())->createForNewestSupportedVersion();
$finder = new NodeFinder();
foreach (['symfony/src' => 'Symfony\\', 'src' => '', 'laravel/src' => 'Laravel\\'] as $root => $prefix) {
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root)) as $file) {
        if ($file->getExtension() !== 'php') {
            continue;
        }
        $nodes = $parser->parse(file_get_contents($file->getPathname()));
        foreach ($finder->findInstanceOf($nodes, Node\Stmt\ClassMethod::class) as $method) {
            $secrets = [];
            foreach ($method->params as $param) {
                if ($param->type === null || !$finder->findFirst([$param->type], static fn(Node $node) => $node instanceof Node\Name && $node->getLast() === 'Secret')) {
                    continue;
                }
                if (!$finder->findFirst($param->attrGroups, static fn(Node $node) => $node instanceof Node\Attribute && $node->name->getLast() === 'SensitiveParameter')) {
                    throw new LogicException("Unmarked credential in $file");
                }
                $secrets[] = $param->var->name;
            }
            foreach ($finder->findInstanceOf($method->stmts ?? [], Node\ArrayItem::class) as $item) {
                if ($item->value instanceof Node\Expr\Variable && in_array($item->value->name, $secrets, true)) {
                    throw new LogicException("Implicit secret in array $file:" . $item->getStartLine());
                }
            }
        }
    }
}
