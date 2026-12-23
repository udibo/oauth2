#!/usr/bin/env bash
# Build the PHP API reference from a source tree: api-reference.sh [php-dir] [output-dir].
set -euo pipefail
source=$(realpath "${1:-.}")
output=$(realpath -m "${2:-artifacts/reference}")
version=3.10.0
sha256=fe1e7c23ba3329aa6f19ac3c807446159a431a195ec5d9163b0c281a15105207
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsSL -o "$work/phpDocumentor.phar" \
  "https://github.com/phpDocumentor/phpDocumentor/releases/download/v$version/phpDocumentor.phar"
echo "$sha256  $work/phpDocumentor.phar" | sha256sum -c -
mkdir "$work/src"
cp -R "$source/src" "$work/src/core"
cp -R "$source/laravel/src" "$work/src/laravel"
cp -R "$source/symfony/src" "$work/src/symfony"
mkdir -p "$work/.phpdoc/template"
cp "$(dirname "$(realpath "$0")")/../reference/index.html.twig" "$work/.phpdoc/template/"
rm -rf "$output"
(cd "$work" && php -d memory_limit=2G phpDocumentor.phar run --no-interaction \
  -d src -t "$output" --cache-folder cache \
  --title "Udibo OAuth2 for PHP" --visibility=public)
grep -q "Framework integrations" "$output/index.html"
grep -o 'href="\(namespaces\|classes\)/[^"]*"' "$output/index.html" | cut -d'"' -f2 |
  while read -r page; do test -s "$output/$page" || { echo "Landing page links missing $page" >&2; exit 1; }; done
for page in index classes/Udibo-OAuth2-{Resource-ResourceServer,Client-DirectClient,Bff-Bff,Server-AuthorizationServer,Laravel-OAuth2Routes,Symfony-OAuth2Routes}; do
  test -s "$output/$page.html"
done
