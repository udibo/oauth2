# PHP release readiness

Publication is disabled. The owner must first release udibo/http-error, then
replace the path repository and dev-main dependency with the released version,
refresh the lock and verify the clean consumer without the local checkout.
The release workflow refuses a development path dependency.

## Owner setup

1. Create the read-only udibo/oauth2-php, udibo/oauth2-laravel-php and
   udibo/oauth2-symfony-php mirrors. Set PHP_MIRROR_TOKEN to a mirror-only
   contents-write credential in a protected php-release environment restricted
   to main and php/v* tags. The `version` job commits and tags main from the
   `release` environment with its DEPLOY_KEY, the deploy key the main ruleset
   lets bypass.
2. Claim the udibo vendor on Packagist and connect the mirror for automatic
   GitHub updates. Packagist reads plain mirror tags directly. No registry
   upload credential is needed.
3. Configure phpDocumentor on version tags, host its output on the project's
   documentation site and register the URL in docs/languages.json. Verify the
   first php Codecov upload with CODECOV_TOKEN.
4. Review the parity ledgers, independent security and design reviews, and
   the checklist on #664. Only the owner sets PHP_RELEASE_ENABLED to true.

## Automation

Run python3 php/scripts/release.py --dry-run and bash php/scripts/split.sh
from the repository root. The latter checks a temporary bare mirror. Composer
infers the package version from the plain mirror tag. extra.release-version
records a prepared release without overriding that inference.

On a successful main build, conventional commits affecting shipped files
choose the next release. Features and pre-1.0 breaking changes bump minor.
Fixes, dependency updates, performance changes and reverts bump patch.
A prepared higher version, changelog and skill pin take precedence. The
workflow commits the release, tags php/vX.Y.Z, splits history and creates
a GitHub release. Never publish or push release tags by hand.

The core and adapter mirrors receive the same plain tag. Each adapter
requires the core through Composer's self.version constraint so the
tested pair resolves together. Connect each mirror to Packagist and
grant the mirror token write access to each before enabling releases.
Run `bash php/scripts/split.sh HEAD "" laravel` to verify the adapter split locally.
Use the same command with symfony in place of laravel to verify the bundle.

## Cut over to the first HTTP error release

After Packagist indexes udibo/http-error 0.1.0, remove the path repository
from php/composer.json and change the requirement to ^0.1.0. From php/
run `composer update udibo/http-error --no-plugins --no-scripts`. Check that
the lock entry has a release version, a distribution URL and no path.
Commit both files together, then require the clean consumer job before
enabling releases. The job creates an empty cache, resolves http-error
transitively from Packagist and audits each installed runtime. No sibling
checkout is needed once the manifest uses the published requirement.
Keep the cooldown exemption limited to the exact Udibo package names.
