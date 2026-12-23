import {publicSuffixListInfo, isPublicSuffix} from "../../typescript/src/server/public-suffix/mod.ts";
import {PUBLIC_SUFFIX_RULES} from "../../typescript/src/server/public-suffix/rules.ts";
import {checkRedirectUriPattern} from "../../typescript/src/server/redirect-uri.ts";

const domains = new Set(["", "co.uk.", "CO.UK", "公司.cn", "a..example", "."]);
for (const rule of PUBLIC_SUFFIX_RULES.split("\n")) {
  const domain = rule.replace(/^!/, "").replace(/^\*\./, "example.");
  domains.add(domain);
  domains.add("child." + domain);
}
const patterns = ["https://example.com/", "invalid*", "http://*.example.com", "https://*.*.example.com",
  "https://bad..example.com/*", "https://example.org/*", "https://app.*.org", "https://*.example.com.",
  "https://*.example.com", "https://*.co.uk", "https://*.ck", "https://*.foo.ck"];
console.log(JSON.stringify({
  info: publicSuffixListInfo,
  domains: Array.from(domains, d => [d, isPublicSuffix(d)]),
  rules: patterns.map(p => [p, checkRedirectUriPattern(p, isPublicSuffix)?.rule ?? null]),
}));
