<?php

declare(strict_types=1);

use Symfony\Component\HttpFoundation\{Request,Response};

require_once __DIR__ . '/Harness.php';

/** Dispatch wire scenarios through the same controller or router an application uses. */
trait FrameworkSuites
{
    abstract protected function router(Harness $handler): Closure;

    public function testServerThroughFramework(): void
    {
        $this->runSuite('server', new Harness(server: new ServerHarness(new PDO('sqlite::memory:'))));
    }

    public function testBffThroughFramework(): void
    {
        $this->runSuite('bff', new Harness(browser: new BffHarness(null)));
    }

    private function runSuite(string $name, Harness $handler): void
    {
        $route = $this->router($handler);
        $worker = proc_open(['node',"scripts/$name.ts"], [['pipe','r'],['pipe','w'],STDERR], $pipes, __DIR__ . '/..');
        self::assertIsResource($worker);
        try {
            while (($line = fgets($pipes[1])) !== false) {
                [$method,$path,$headers,$body] = json_decode($line, flags: JSON_THROW_ON_ERROR);
                $server = ['REQUEST_METHOD' => $method,'REQUEST_URI' => $path,'HTTP_HOST' => $headers->host,'QUERY_STRING' => explode('?', $path, 2)[1] ?? ''];
                $request = new Request(server: $server, content: $name === 'bff' ? base64_decode($body, true) : $body);
                $request->headers->replace((array) $headers);
                $reply = $route($request);
                self::assertInstanceOf(Response::class, $reply);
                $payload = $reply->getContent();
                $out = json_encode([$reply->getStatusCode(),$reply->headers->all(),$name === 'bff' ? base64_encode($payload) : $payload], JSON_THROW_ON_ERROR) . "\n";
                self::assertSame(strlen($out), fwrite($pipes[0], $out));
            }
        } finally {
            fclose($pipes[0]);
            fclose($pipes[1]);
            $status = proc_close($worker);
        }
        self::assertSame(0, $status);
    }
}
