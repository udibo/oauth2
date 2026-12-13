import {safeReturnTo, loginContinuation} from "../../typescript/src/utils/url.ts";

const paths = [null, "", "/", "relative", "/profile", "/a/../profile?x=1&x=2",
  "/profile?q=a!'()*#frag", "/profile/", "/profile/.", "/café", "/caf%C3%A9",
  "/path/..//host", "/%2e//host", "/a/%2e%2e//host", "//other", "/\\other",
  "/one\\two", "/line\nfeed", "/😀", "/🟢".repeat(682), "/🟢".repeat(683)];
for (const value of paths) {
  for (const authorizeEndpoint of [undefined, "/profile", "https://issuer.example//profile", "/caf%C3%A9", "café"]) {
    const accepted = safeReturnTo(value);
    const next = loginContinuation(value, {authorizeEndpoint});
    console.log(JSON.stringify({value, authorizeEndpoint, accepted, next}));
  }
}
