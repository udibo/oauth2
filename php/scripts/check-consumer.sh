#!/usr/bin/env bash
set -euo pipefail
http=$(realpath ../../http-error/php)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
composer archive --format=zip --dir="$work" --file=package
unzip -q "$work/package.zip" -d "$work/package"
for path in "$PWD" "$work/package"; do
  mkdir -p "$work/app"
  (
    cd "$work/app"
    jq -n --arg http "$http" --arg path "$path" '{
      repositories: [{type:"path",url:$http,options:{symlink:false,versions:{"udibo/http-error":"dev-main"}}},{type:"path",url:$path,options:{symlink:false,versions:{"udibo/oauth2":"dev-main"}}}],
      require: {"udibo/http-error":"dev-main","udibo/oauth2":"dev-main"},
      config: {policy:{cooldown:{period:"3 days",ignore:["udibo/http-error","udibo/oauth2"]}}}
    }' > composer.json
    composer update --no-dev --no-plugins --no-scripts --no-interaction
    vendor/bin/udibo-oauth2 oidc keygen --help > /dev/null
    if vendor/bin/udibo-oauth2 idp dev 2>error; then exit 1; fi
    grep -q "composer require --dev react/http nyholm/psr7" error
    php -r 'require "vendor/autoload.php"; exit((new Udibo\OAuth2\Scope("0"))->jsonSerialize() === "0" ? 0 : 1);'
    php -r '
      require "vendor/autoload.php";
      $clock = new class implements Psr\Clock\ClockInterface {
        public function now(): DateTimeImmutable { return new DateTimeImmutable("@123"); }
      };
      $cache = new Udibo\OAuth2\Client\MemoryDiscoveryCache($clock);
      try {
        new Udibo\OAuth2\Client\CoalescingDiscoveryCache($cache);
        exit(1);
      } catch (InvalidArgumentException $e) {
        if (!str_contains($e->getMessage(), "revolt/event-loop")) { throw $e; }
      }
    '
    composer licenses --format=json | jq -e 'all(.dependencies[]; .license | length > 0 and all(.[]; IN("Apache-2.0","BSD-2-Clause","BSD-3-Clause","ISC","MIT","Unicode-3.0","Zlib")))'
  )
  mv "$work/app" "$work/consumer-$(basename "$path")"
done
# Exercise the published contract kit outside the source checkout.
cp examples/PolicyTest.php tests/TenantContractTest.php "$work/consumer-package/"
(
  cd "$work/consumer-package"
  composer require --dev "nyholm/psr7:^1.8.3" 'phpunit/phpunit:^12 || ^13' --no-plugins --no-scripts --no-interaction
  php -r '
    require "vendor/autoload.php";
    try {
        new Udibo\OAuth2\Bridge\HttpFoundationBridge(new Nyholm\Psr7\Factory\Psr17Factory());
        exit(1);
    } catch (LogicException $e) {
        if (!str_contains($e->getMessage(), "symfony/psr-http-message-bridge")) { throw $e; }
    }
  '
  vendor/bin/phpunit PolicyTest.php TenantContractTest.php
)

# Install each adapter and the matching core archive outside the checkout.
for adapter in laravel; do
  composer --working-dir="$adapter" validate --strict
  composer --working-dir="$adapter" archive --format=zip --dir="$work" --file="$adapter"
  unzip -q "$work/$adapter.zip" -d "$work/$adapter"
  mkdir "$work/app-$adapter"
  (
    cd "$work/app-$adapter"
    jq -n --arg http "$http" --arg path "$work" --arg name "udibo/oauth2-$adapter" --arg adapter "$adapter" '{
      repositories: [
        {type:"path",url:$http,options:{symlink:false,versions:{"udibo/http-error":"dev-main"}}},
        {type:"path",url:($path+"/package"),options:{symlink:false,versions:{"udibo/oauth2":"0.1.0"}}},
        {type:"path",url:($path+"/"+$adapter),options:{symlink:false,versions:{($name):"0.1.0"}}}],
      require: {"udibo/http-error":"dev-main",($name):"0.1.0","nyholm/psr7":"^1.8.3"},
      config: {policy:{cooldown:{period:"3 days",ignore:["udibo/http-error","udibo/oauth2",$name]}}}
    }' >composer.json
    composer update --no-dev --no-plugins --no-scripts --no-interaction
    composer licenses --format=json | jq -e 'all(.dependencies[]; .license | length > 0 and all(.[]; IN("Apache-2.0","BSD-2-Clause","BSD-3-Clause","ISC","MIT","Unicode-3.0","Zlib")))'
    php -r '
      require "vendor/autoload.php";
      $adapter = $argv[1];
      $map = json_decode(file_get_contents("vendor/udibo/oauth2-$adapter/composer.json"),true)["autoload"]["psr-4"];
      foreach (glob("vendor/udibo/oauth2-$adapter/src/*.php") as $file) {
          if (!class_exists(array_key_first($map).basename($file,".php"))) {
              throw new LogicException($file);
          }
      }
    ' "$adapter"
  )
done
