import {loadBffScenarioFiles, runBffScenario} from "../../conformance/runner/src/bff.ts";
import {FakeServer} from "../../conformance/runner/src/fake-server.ts";
import {fakeJwks} from "../../conformance/runner/src/sign.ts";
import {startBridge} from "./_bridge.ts";

const bridge = await startBridge();
const fakes={issuer:new FakeServer(),upstream:new FakeServer()};
try {
  await fakes.issuer.start();
  await fakes.upstream.start();
  fakes.issuer.serveJwks(await fakeJwks());
  let count=0,failures=0;
  for(const file of loadBffScenarioFiles()) for(const scenario of file.scenarios){
    try {await runBffScenario(bridge.url,fakes,scenario);count++;}
    catch(error){console.error(scenario.id,String(error).slice(0,240));failures++;}
  }
  console.error(count,"BFF scenarios passed,",failures,"failed");
  if(failures||count<101)process.exitCode=1;
}finally{
  await fakes.issuer.close();
  await fakes.upstream.close();
  bridge.close();
}
