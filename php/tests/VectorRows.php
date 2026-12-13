<?php

declare(strict_types=1);

/** Give each shared input a stable PHPUnit result, independent of descriptive labels. */
final class VectorRows
{
    public static function read(string $name): stdClass
    {
        return json_decode(file_get_contents(__DIR__ . "/../../conformance/vectors/$name.json"), flags: JSON_THROW_ON_ERROR);
    }

    public static function load(string $name, string ...$groups): iterable
    {
        $suite = self::read($name);
        foreach ($groups as $group) {
            foreach ($suite->$group as $index => $row) {
                yield "$name/$group/$index" => [$row, $group, $suite, $index];
            }
        }
    }
}
