#!/usr/bin/env bash
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export COMPOSER_CACHE_DIR="$work/composer-cache"
version=$(jq -er '.extra["release-version"]' composer.json)
# Consumers inherit the exact-version advisory exemptions the package itself takes.
ignored=$(jq -c '.config.policy.cooldown.ignore // []' composer.json)
http=""
if jq -e '.require["udibo/http-error"] == "dev-main"' composer.json >/dev/null; then
    # Before the first release, build a clean archive of the pinned source.
    http=$(realpath ../../http-error/php)
    mkdir "$work/http-source"
    git -C "$http/.." archive HEAD:php | tar -x -C "$work/http-source"
    composer --working-dir="$work/http-source" archive --format=zip --dir="$work" --file=http
    unzip -q "$work/http.zip" -d "$work/http"
    http="$work/http"
fi

# On cutover, let Composer resolve http-error transitively from Packagist.
consumer_manifest() {
    jq -n --arg http "$http" --arg version "$version" --argjson ignored "$ignored" "$@" | jq --arg http "$http" '
        if $http == "" then
            del(.require["udibo/http-error"]) | .repositories |= map(select(.url != ""))
        else . end' > composer.json
}
composer archive --format=zip --dir="$work" --file=package
unzip -q "$work/package.zip" -d "$work/package"
for path in "$PWD" "$work/package"; do
  mkdir -p "$work/app"
  (
    cd "$work/app"
    consumer_manifest --arg path "$path" '{
      repositories: [{type:"path",url:$http,options:{symlink:false,versions:{"udibo/http-error":"dev-main"}}},{type:"path",url:$path,options:{symlink:false,versions:{"udibo/oauth2":"dev-main"}}}],
      require: {"udibo/http-error":"dev-main","udibo/oauth2":"dev-main"},
      config: {policy:{cooldown:{period:"3 days",ignore:(["udibo/http-error","udibo/oauth2"] + $ignored | unique)}}}
    }'
    composer update --no-dev --no-plugins --no-scripts --no-interaction
    composer audit --no-dev
    vendor/bin/udibo-oauth2 oidc keygen --help > /dev/null
    php -r 'require "vendor/autoload.php"; exit((new Udibo\OAuth2\PublicSuffixList())("com") ? 0 : 1);'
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
  composer audit
  cp -R vendor/udibo/oauth2/examples .
  for example in resource testing authorization-server bff mfa passkeys; do
    php -d zend.assertions=1 -d assert.exception=1 "examples/$example.php"
  done
  vendor/bin/phpunit PolicyTest.php TenantContractTest.php
)

# Install each adapter and the matching core archive outside the checkout.
root=$PWD
for adapter in laravel symfony; do
  composer --working-dir="$adapter" validate --strict
  composer --working-dir="$adapter" archive --format=zip --dir="$work" --file="$adapter"
  unzip -q "$work/$adapter.zip" -d "$work/$adapter"
  test -s "$work/$adapter/examples/routes.php"
  mkdir "$work/app-$adapter"
  (
    cd "$work/app-$adapter"
    consumer_manifest --arg path "$work" --arg name "udibo/oauth2-$adapter" --arg adapter "$adapter" '{
      repositories: [
        {type:"path",url:$http,options:{symlink:false,versions:{"udibo/http-error":"dev-main"}}},
        {type:"path",url:($path+"/package"),options:{symlink:false,versions:{"udibo/oauth2":$version}}},
        {type:"path",url:($path+"/"+$adapter),options:{symlink:false,versions:{($name):$version}}}],
      require: {"udibo/http-error":"dev-main",($name):$version,"nyholm/psr7":"^1.8.3"},
      config: {policy:{cooldown:{period:"3 days",ignore:(["udibo/http-error","udibo/oauth2",$name] + $ignored | unique)}}}
    }'
    composer update --no-dev --no-plugins --no-scripts --no-interaction
    composer audit --no-dev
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
    if [[ "$adapter" == symfony && "$(php -r 'echo PHP_MINOR_VERSION;')" == 4 ]]; then
      for series in 6.4 7.4 8.1; do
        constraints=$(jq -r --arg series "$series" '.require | keys[] | select(startswith("symfony/")) | .+":"+$series+".*"' "$root/symfony/composer.json")
        mapfile -t packages <<<"$constraints"
        composer require --dev "phpunit/phpunit:^12 || ^13" "revolt/event-loop:^1" "${packages[@]}" --with-all-dependencies --no-plugins --no-scripts --no-interaction
        (cd "$root" && "$work/app-$adapter/vendor/bin/phpunit" --no-configuration --bootstrap "$work/app-$adapter/vendor/autoload.php" symfony/tests)
      done
    fi
  )
done
