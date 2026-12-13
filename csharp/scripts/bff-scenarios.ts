import { loadBffScenarioFiles, runBffScenario } from "../../conformance/runner/src/bff.ts";
import { FakeServer } from "../../conformance/runner/src/fake-server.ts";
import { fakeJwks } from "../../conformance/runner/src/sign.ts";
const fakes={issuer:new FakeServer(),upstream:new FakeServer()};
await fakes.issuer.start();
await fakes.upstream.start();
fakes.issuer.serveJwks(await fakeJwks());
let count=0;
try {
  for(const file of loadBffScenarioFiles()) for(const s of file.scenarios) {
    if(!/^bff\.((sign-in|session|callback|origin|logout|backchannel)\.|hardening\.(pkce|return-to|session-max)|id-token\.(wrong|expired|foreign|unsigned)|cookie-store\.(round-trip|oldest|tampered|large|logout))/.test(s.id))continue;
    console.log(s.id);
    await runBffScenario(process.argv[2],fakes,s);
    count++;
  }
  if(count<76)throw Error("Missing BFF coverage");
} finally {
  await fakes.issuer.close();
  await fakes.upstream.close();
}
