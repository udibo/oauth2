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
$response = (new Harness(new PDO('sqlite:' . getenv('HARNESS_DB'))))->handle($request);
http_response_code($response->getStatusCode());
foreach ($response->getHeaders() as $name => $values) {
    foreach ($values as $value) {
        header("$name: $value", false);
    }
}
echo $response->getBody();
