export const versions = { deno: "2.9.9", bun: "1.5.0", wrangler: "4.177.0" };

// A new first-party release is the subject of the check. Apply the
// three-day delay to external packages, including transitive dependencies.
export const installEnv = {
  ...process.env,
  npm_config_before: new Date(Date.now() - 3 * 86400000).toISOString(),
  npm_config_min_release_age_exclude: "@udibo/*",
};
