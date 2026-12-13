<?php

declare(strict_types=1);
use Udibo\OAuth2\{GrantType,ClientRegistration,User,Secret};
use Udibo\OAuth2\Store\{MemoryUserService,MemoryClientService,PdoTokenRows};
use Udibo\OAuth2\Testing\ManualClock;

require __DIR__ . '/../vendor/autoload.php';
require __DIR__ . '/GrantConcurrencyTest.php';

[$file,$time,$type,$parent,$access,$refresh] = json_decode(stream_get_contents(STDIN), flags: JSON_THROW_ON_ERROR);
$db = new PDO(getenv('WINDOW_TEST_DSN') ?: 'sqlite:' . $file, getenv('WINDOW_DB_USER') ?: null, getenv('WINDOW_DB_PASSWORD') ?: null);
$driver = $db->getAttribute(PDO::ATTR_DRIVER_NAME);
if ($driver !== 'sqlite') {
    $name = $driver === 'mysql' ? 'DATABASE()' : 'current_database()';
    if ($db->query("SELECT $name")->fetchColumn() !== 'udibo_php_contract_test') {
        throw new LogicException('Expected the isolated test database');
    }
}
$users = new MemoryUserService();
$user = new User('test', 'test');
$users->add($user, new Secret('fixture'));
$clients = new MemoryClientService($users);
$client = new ClientRegistration('app', [GrantType::AuthorizationCode,GrantType::DeviceCode,GrantType::RefreshToken], ['https://app.example/cb']);
$clients->add($client);
$clock = new ManualClock(new DateTimeImmutable($time));
$rows = new GrantTestRows(new PdoTokenRows($db));
$store = new GrantTestStore($rows, $clients, $users, $clock);
$rows->notify = true;
echo $store->attempt(GrantType::from($type), new Secret($parent), new Secret($access), new Secret($refresh), $client, $user, $clock) ? "won\n" : "lost\n";
