'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict'),{Readable}=require('node:stream');
const {renderHandler}=require('./render-handler.cjs'),{renderSettings}=require('./start-render-test.cjs');
const hostname='keyless-fixture.onrender.com',accessToken='a'.repeat(64);
async function invoke(handler,overrides={}){
 const req=Readable.from([Buffer.from(overrides.body||'{}')]);req.method=overrides.method||'POST';req.url=overrides.url||'/rpc';req.headers={host:hostname,authorization:'Bearer '+accessToken,'content-type':'application/json','x-forwarded-proto':'https',...overrides.headers};req.setTimeout=()=>{};
 let status,body;const res={setHeader(){},writeHead(value){status=value;},end(value){body=JSON.parse(value);}};
 await handler(req,res);return{status,body};
}
test('Render adapter permits signed-RPC dispatch only with private ingress credentials',async()=>{
 let calls=0;const handler=renderHandler({hostname,accessToken,authority:{handle(){calls++;return{signed:'test'};}}});
 assert.equal((await invoke(handler)).status,200);assert.equal(calls,1);
 for(const headers of [{authorization:''},{host:'wrong.onrender.com'},{origin:'https://example.com'},{'x-forwarded-proto':'http'},{'x-forwarded-proto':'https,http'}])assert.notEqual((await invoke(handler,{headers})).status,200);
 assert.equal(calls,1);assert.deepEqual((await invoke(handler,{method:'GET',url:'/healthz',headers:{authorization:''}})).body,{status:'up'});assert.equal(calls,1);
});
test('Render adapter bounds bodies and requests and hides verifier errors',async()=>{
 const handler=renderHandler({hostname,accessToken,authority:{handle(){throw Error('private detail');}}});
 assert.deepEqual(await invoke(handler),{status:400,body:{}});assert.equal((await invoke(handler,{body:'x'.repeat(17000)})).status,413);
 for(let i=0;i<58;i++)await invoke(handler);
 assert.equal((await invoke(handler)).status,429);
});
test('Render settings require explicit disposable deployment mode and a valid port',()=>{
 const env={RENDER:'true',KEYLESS_HOSTED_TEST:'disposable-only',RENDER_EXTERNAL_HOSTNAME:hostname,PORT:'10000',KEYLESS_TEST_DATA_DIR:require('node:path').resolve('fixture-data')};
 assert.equal(renderSettings(env).port,10000);
 for(const change of [{RENDER:''},{KEYLESS_HOSTED_TEST:''},{PORT:'0'},{PORT:'65536'},{KEYLESS_TEST_DATA_DIR:'relative'},{RENDER_EXTERNAL_HOSTNAME:'attacker.example'}])assert.throws(()=>renderSettings({...env,...change}));
});
