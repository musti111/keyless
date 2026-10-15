'use strict';
const fs=require('node:fs'),path=require('node:path'),c=require('node:crypto'),http=require('node:http');
const {servicePreflight}=require('./service-preflight.cjs'),{openAuthority}=require('./authority.cjs'),{renderHandler}=require('./render-handler.cjs');
function renderSettings(env){
 if(env.RENDER!=='true'||env.KEYLESS_HOSTED_TEST!=='disposable-only')throw Error('Explicit Render disposable-test mode required');
 const hostname=env.RENDER_EXTERNAL_HOSTNAME,port=Number(env.PORT);
 if(!/^[a-z0-9-]+\.onrender\.com$/.test(hostname||'')||!/^\d+$/.test(env.PORT||'')||!Number.isInteger(port)||port<1024||port>65535)throw Error('Invalid Render endpoint');
 const directory=env.KEYLESS_TEST_DATA_DIR;
 if(!directory||!path.isAbsolute(directory))throw Error('Absolute persistent test directory required');
 return{hostname,port,directory};
}
async function startRenderTest(env=process.env){
 const {hostname,port,directory}=renderSettings(env);
 const spec={configFile:path.join(directory,'public-config.json'),keyFile:path.join(directory,'service-key.pem'),databaseFile:path.join(directory,'authority.sqlite')};
 const checked=servicePreflight({...spec,allowPending:true});
 if(checked.endpoint!=='https://'+hostname+'/rpc')throw Error('Configured endpoint differs from Render hostname');
 const tokenFile=path.join(directory,'access-token.txt'),stat=fs.lstatSync(tokenFile);
 if(!stat.isFile()||stat.isSymbolicLink()||stat.size>128)throw Error('Invalid access token file');
 const accessToken=fs.readFileSync(tokenFile,'utf8').trim();
 const key=c.createPrivateKey(fs.readFileSync(spec.keyFile));const authority=openAuthority(spec.databaseFile,key);
 try{
  const rpc=renderHandler({authority,hostname,accessToken});
  const publicConfig=JSON.parse(fs.readFileSync(spec.configFile,'utf8'));
  const proof=env.KEYLESS_PHONE_PROOF_TEST==='enabled'?require('./phone-proof.cjs').phoneProofHandler({key,hostname,audience:publicConfig.audience,scope:publicConfig.scope}):null;
  const trustMode=env.KEYLESS_BROWSER_TRUST_MODE||'diagnostic';
  if(!['diagnostic','authority'].includes(trustMode))throw Error('Invalid browser trust mode');
  const browser=env.KEYLESS_BROWSER_SIGNIN_TEST==='enabled'?require('./browser-signin.cjs').browserSigninHandler({key,hostname,audience:publicConfig.audience,scope:publicConfig.scope,phonePublicKey:env.KEYLESS_BROWSER_TEST_PHONE_KEY,authorizePhone:trustMode==='authority'?authority.authorizePhone:null}):null;
  const server=http.createServer({maxHeaderSize:8192},(req,res)=>{if(browser&&(req.url==='/browser-test'||req.url?.startsWith('/browser-test/')))return browser(req,res);if(proof&&req.url?.startsWith('/phone-proof/'))return proof(req,res);return rpc(req,res);});
  server.maxConnections=32;server.requestTimeout=5000;server.headersTimeout=5000;server.keepAliveTimeout=1000;server.maxRequestsPerSocket=20;
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(port,'0.0.0.0',resolve);});
  let stopping;return{info:{...checked,mode:'render-disposable-test',port},stop(){return stopping||=(new Promise(resolve=>{server.close(()=>{authority.close();resolve();});server.closeAllConnections();}));}};
 }catch(error){authority.close();throw error;}
}
module.exports={renderSettings,startRenderTest};
if(require.main===module)startRenderTest().then(service=>{console.log(JSON.stringify(service.info));for(const signal of ['SIGINT','SIGTERM'])process.once(signal,()=>service.stop().catch(()=>{process.exitCode=1;}));}).catch(error=>{console.error(error.message);process.exitCode=1;});
