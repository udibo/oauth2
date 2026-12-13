# Ruby development

Read the [shared rules](../PORTING.md) and [Ruby decisions](PORTING.md).
From this directory use Ruby 3.4+ and Bundler 4.1.2.

- Install with `bundle install` and keep the three-day cooldown.
- Run `COVERAGE=1 bundle exec rake` then `ruby scripts/coverage.rb`.
- Run `bundle exec rubocop`, `bundle exec steep check`, `bundle exec ruby scripts/docs.rb`,
  `bundle exec ruby scripts/licenses.rb` and `bundle exec bundle-audit check --update`.
- Run `node scripts/export-map.ts --check` and `bundle exec ruby scripts/error_catalog.rb --check`.
  Regenerate either file by omitting the check flag.
- Run `bash scripts/consumer.sh` for an isolated install.
- Use shared vectors and spec cases for behavior. Record outstanding files
  in [VECTORS.md](VECTORS.md). Keep secret material out of assertion messages.
- The owner controls release activation. Never publish or tag manually.
