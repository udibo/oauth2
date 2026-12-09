import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { check, parseLcov } from "./coverage-floor.ts";

const workspace = "/work/rust";

const lcov = `SF:/work/rust/crates/udibo-oauth2/src/scope.rs
LF:10
LH:9
end_of_record
SF:crates/udibo-oauth2/src/lib.rs
LF:10
LH:10
end_of_record
SF:/work/rust/crates/udibo-oauth2-axum/src/lib.rs
LF:4
LH:2
end_of_record
SF:/home/runner/.cargo/registry/src/serde/lib.rs
LF:100
LH:0
end_of_record
`;

describe("coverage-floor", () => {
  it("sums lines per crate and skips files outside crates/", () => {
    const crates = parseLcov(lcov, workspace);
    assert.deepEqual(Object.fromEntries(crates), {
      "udibo-oauth2": { lines: 20, hit: 19 },
      "udibo-oauth2-axum": { lines: 4, hit: 2 },
    });
  });

  it("passes at or above every floor and prints the total", () => {
    const { table, failures } = check(parseLcov(lcov, workspace), {
      total: 87.5,
      crates: { "udibo-oauth2": 95, "udibo-oauth2-axum": 50 },
    });
    assert.deepEqual(failures, []);
    assert.match(table, /\| \*\*Total\*\* \| 24 \| 21 \| 87\.50% \| 87\.5% \|/);
  });

  it("fails under a crate floor or the total floor", () => {
    const { failures } = check(parseLcov(lcov, workspace), {
      total: 90,
      crates: { "udibo-oauth2": 95, "udibo-oauth2-axum": 60 },
    });
    assert.deepEqual(failures, [
      "total is at 87.50%, under its 90.0% floor",
      "udibo-oauth2-axum is at 50.00%, under its 60.0% floor",
    ]);
  });

  it("fails when a crate has no floor or a floor has no crate", () => {
    const { failures } = check(parseLcov(lcov, workspace), {
      total: 0,
      crates: { "udibo-oauth2": 0, "udibo-oauth2-gone": 0 },
    });
    assert.deepEqual(failures, [
      "udibo-oauth2-axum has no floor in coverage-floors.json",
      "udibo-oauth2-gone has a floor but no coverage data",
    ]);
  });

  it("shows the unit tests alone beside the merged coverage", () => {
    const unit = parseLcov(lcov.replace("LH:9", "LH:5"), workspace);
    const { table, failures } = check(
      parseLcov(lcov, workspace),
      { total: 87.5, crates: { "udibo-oauth2": 95, "udibo-oauth2-axum": 50 } },
      unit,
    );
    assert.deepEqual(failures, []);
    assert.match(table, /\| `udibo-oauth2` \| 20 \| 19 \| 95\.00% \| 75\.00% \| 95\.0% \|/);
    assert.match(table, /\| \*\*Total\*\* \| 24 \| 21 \| 87\.50% \| 70\.83% \| 87\.5% \|/);
  });
});
