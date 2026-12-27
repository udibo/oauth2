<?php
require 'vendor/autoload.php';
use Udibo\OAuth2\{SystemClock,Scope,Secret,BasicAuth};
use Udibo\OAuth2\Client\{DirectClient,ClientHttp};
use Udibo\OAuth2\Resource\{IntrospectionTokenReader,TokenProjection};
function ask($u){echo "$u\n";return trim(fgets(STDIN));}
[$script,$n,$issuer,$scope,$mode]=$argv;
$f=new Nyholm\Psr7\Factory\Psr17Factory;
$clock=new SystemClock;
$http=new ClientHttp(new GuzzleHttp\Client(['timeout'=>15]),$f,$f,15000);
$secret=new Secret('lab-secret');
$c=new DirectClient($http,$clock,new Udibo\OAuth2\Store\MemoryAuthRequestStorage($clock),$issuer,'lab','http://127.0.0.1:9100/cb',$secret);
$m=$c->discover();
function login(){
 global $n,$c,$scope;
 $u=$c->login(new Scope($scope),$n=='op'?['prompt'=>'consent']:[])->url->expose();
 $t=$c->callback(ask($u));
 assert($c->verifyIdToken($t->idToken)->sub===$c->getUserInfo($t)->sub);
 echo "login userinfo OK\n";
 return $t;
}
$t=login();$kid=explode('.',$t->idToken->expose())[0];
for($i=0;$i<2;$i++){ $a=$t->refreshToken->expose(); $t=$c->refresh($t); assert($a!==$t->refreshToken->expose()); }
echo "refresh OK\n";
$r=new IntrospectionTokenReader($http,$m->introspection_endpoint??'http://127.0.0.1:4445/admin/oauth2/introspect',new BasicAuth('lab',$secret),TokenProjection::standard());
assert($r->getToken($t->accessToken->expose()) && !$r->getToken('invalid'));
echo "api OK\n";
assert(ask("api ".$n." ".$t->accessToken->expose())==="ok");
assert(str_ends_with(ask($c->logout($t,function () use (&$t) { $t = null; },'http://127.0.0.1:9100/done')->url->expose()),'/done'));
echo "logout OK\n";
if ($mode === "switch") { assert($t === null); exit; }
ask("rotate $n");
assert($kid!==explode('.',login()->idToken->expose())[0]);
echo "keys OK\n";
