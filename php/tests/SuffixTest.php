<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{PublicSuffixList,RedirectUri};

final class SuffixTest extends TestCase
{
    public function testGeneratedSnapshot(): void
    {
        $process = proc_open(['node','scripts/suffix-interop.ts'], [['pipe','r'],['pipe','w'],STDERR], $pipes, __DIR__ . '/..');
        self::assertIsResource($process);
        fclose($pipes[0]);
        $text = stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        self::assertSame(0, proc_close($process));
        $suite = json_decode($text, flags: JSON_THROW_ON_ERROR);
        $list = new PublicSuffixList();
        self::assertEquals($suite->info, (object) get_object_vars($list));
        foreach ($suite->domains as [$domain, $expected]) {
            self::assertSame($expected, $list($domain), $domain);
        }
        foreach ($suite->rules as [$pattern, $expected]) {
            self::assertSame($expected, RedirectUri::checkPattern($pattern, $list)?->rule->value, $pattern);
        }
    }
}
