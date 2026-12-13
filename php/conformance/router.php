<?php

declare(strict_types=1);

use Nyholm\Psr7\Factory\Psr17Factory;

require __DIR__ . '/../vendor/autoload.php';
require __DIR__ . '/Harness.php';

$factory = new Psr17Factory();
$request = $factory->createServerRequest($_SERVER['REQUEST_METHOD'], $_SERVER['REQUEST_URI'])
    ->withBody($factory->createStream(file_get_contents('php://input')));
foreach (getallheaders() as $name => $value) {
    $request = $request->withHeader($name, $value);
}
$response = (new Harness(new PDO('sqlite:' . getenv('HARNESS_DB')), new ServerHarness(new PDO('sqlite:' . getenv('HARNESS_TOKENS'))), new BffHarness(new PDO('sqlite:' . getenv('HARNESS_TOKENS')))))->handle($request);
foreach ($response->getHeaders() as $name => $values) {
    foreach ($values as $value) {
        header("$name: $value", false);
    }
}
// PHP sets 401 when emitting WWW-Authenticate, even on an insufficient_scope response.
http_response_code($response->getStatusCode());
echo $response->getBody();
