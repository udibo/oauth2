import {createServer} from "node:http";
import {createInterface} from "node:readline";
import {once} from "node:events";
import {loadBffScenarioFiles, runBffScenario} from "../../conformance/runner/src/bff.ts";
import {FakeServer} from "../../conformance/runner/src/fake-server.ts";
import {fakeJwks} from "../../conformance/runner/src/sign.ts";

let url = process.argv[2];
const server = createServer();
if (!url) {
  const replies = createInterface({input:process.stdin})[Symbol.asyncIterator]();
  let pending = Promise.resolve();
  server.on("request",async(request,response)=>{
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    pending = pending.then(async()=>{
      process.stdout.write(JSON.stringify([request.method,request.url,request.headers,Buffer.concat(chunks).toString("base64")])+"\n");
      const {value,done} = await replies.next();
      if(done) throw Error("PHP handler closed");
      const [status,headers,body] = JSON.parse(value);
      response.writeHead(status,headers);
      response.end(Buffer.from(body,"base64"));
    });
  });
  server.listen(0,"127.0.0.1");
  await once(server,"listening");
  const address = server.address();
  if(!address||typeof address==="string") throw Error("No test port");
  url="http://127.0.0.1:"+address.port;
}
const fakes={issuer:new FakeServer(),upstream:new FakeServer()};
try {
  await fakes.issuer.start();
  await fakes.upstream.start();
  fakes.issuer.serveJwks(await fakeJwks());
  let count=0,failures=0;
  for(const file of loadBffScenarioFiles()) for(const scenario of file.scenarios){
    try {await runBffScenario(url,fakes,scenario);count++;}
    catch(error){console.error(scenario.id,String(error).slice(0,240));failures++;}
  }
  console.error(count,"BFF scenarios passed,",failures,"failed");
  if(failures||count<101)process.exitCode=1;
}finally{
  await fakes.issuer.close();
  await fakes.upstream.close();
  server.close();
  process.stdin.unref();
}
