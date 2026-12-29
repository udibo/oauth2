<?php

declare(strict_types=1);

trait Refusals
{
    /**
     * @param Closure():mixed $operation
     * @param class-string<Throwable> ...$classes
     */
    protected function refusal(Closure $operation, string ...$classes): Throwable
    {
        try {
            $operation();
        } catch (Throwable $error) {
            self::assertNotSame([], array_filter($classes, static fn(string $class) => $error instanceof $class), 'Unexpected ' . $error::class);
            return $error;
        }
        self::fail('Expected ' . implode('|', $classes));
    }
}

trait FiberRace
{
    /**
     * @template T
     * @param Closure(int):T $work
     * @return list<T>
     */
    private function runFibers(int $count, Closure $work): array
    {
        $tasks = [];
        for ($i = 0; $i < $count; ++$i) {
            $task = new Fiber(static function () use ($work, $i) {
                Fiber::suspend();
                return $work($i);
            });
            $task->start();
            $tasks[] = $task;
        }
        return array_map(static function (Fiber $task) {
            $task->resume();
            return $task->getReturn();
        }, $tasks);
    }
}

/** @param array<string, string> $env */
function runConformanceWorker(string $script, Harness $harness, array $env = []): void
{
    $worker = proc_open(['node', $script], [['pipe', 'r'], ['pipe', 'w'], STDERR], $pipes, __DIR__ . '/..', $env + getenv());
    PHPUnit\Framework\Assert::assertIsResource($worker);
    try {
        while (($line = fgets($pipes[1])) !== false) {
            [$method, $path, $headers, $body] = json_decode($line, true, flags: JSON_THROW_ON_ERROR);
            $response = $harness->handle(new Nyholm\Psr7\ServerRequest($method, $path, $headers, base64_decode($body, true)));
            $reply = json_encode([$response->getStatusCode(), $response->getHeaders(), base64_encode((string) $response->getBody())], JSON_THROW_ON_ERROR) . "\n";
            PHPUnit\Framework\Assert::assertSame(strlen($reply), fwrite($pipes[0], $reply));
        }
    } finally {
        fclose($pipes[0]);
        fclose($pipes[1]);
        $status = proc_close($worker);
    }
    PHPUnit\Framework\Assert::assertSame(0, $status);
}
