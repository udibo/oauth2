# PHP development

Read [the repository instructions](../AGENTS.md), [the shared standard](../PORTING.md)
and [the PHP decisions](PORTING.md) before changing the API. Run PHP commands
from this directory. Keep user-visible cases in the shared suites and PHP
integration, concurrency and type checks in PHPUnit. Test both worker models.
Document all public members and obtain independent design review for API changes.
Check the issue's completion criteria in CI before reporting a milestone complete.

Install Composer 2.11 and 64-bit PHP 8.4 with pdo_sqlite and pcntl for
development. Check out udibo/http-error beside this repository at the
revision in scripts/http-error.sh. Run composer install, vendor/bin/phpunit,
vendor/bin/phpstan analyse --memory-limit=512M and vendor/bin/php-cs-fixer
fix --dry-run. Check the export map with node scripts/export-map.ts --check,
the inventories with php scripts/inventory.php and the generated error
metadata with php scripts/errors.php.

Install the runner from conformance/runner using pnpm install --frozen-lockfile.
Run python3 scripts/conformance.py and repeat with --sqlite from php/.
The runner treats a newly passing ledger entry as a failure.

Run `php scripts/fuzz.php 30` to exercise the Basic, DPoP, form, JWT,
passkey, PHC, redirect URI and scope parsers. The nightly job runs for
five minutes. Run `python3 scripts/mutations.py` when changing secrets,
expiry or PKCE. The mutation gate checks the baseline, changes one
expression in a temporary file, and requires an assertion failure from
the same tests. Keep the source selectors current when refactoring.
