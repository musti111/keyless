'use strict';
const fs=require('node:fs'),path=require('node:path');
const {provisionTestService}=require('./provision-test-service.cjs');
const {servicePreflight}=require('./service-preflight.cjs');
// Explicit preparation only. Never run from a service start command.
function prepareHostedTest(directory,hostname){
 if(!path.isAbsolute(directory)||fs.existsSync(directory))throw Error('New absolute preparation directory required');
 if(!/^[a-z0-9-]+\.onrender\.com$/.test(hostname||''))throw Error('Exact Render hostname required');
 fs.mkdirSync(directory,{mode:0o700});
 const service=path.join(directory,'service-data'),client=path.join(directory,'client-private');
 fs.mkdirSync(client,{mode:0o700});
 const result=provisionTestService(service,'https://'+hostname+'/rpc',client);

 for(const name of ['public-config.json','access-token.txt'])fs.copyFileSync(path.join(service,name),path.join(client,name),fs.constants.COPYFILE_EXCL);
 for(const dir of [service,client])for(const name of fs.readdirSync(dir))fs.chmodSync(path.join(dir,name),0o600);
 const checked=servicePreflight({configFile:path.join(service,'public-config.json'),keyFile:path.join(service,'service-key.pem'),databaseFile:path.join(service,'authority.sqlite')});
 if(checked.generation!==0||checked.phase!=='active')throw Error('Fresh test state required');
 fs.writeFileSync(path.join(directory,'READY.json'),JSON.stringify({type:'keyless-disposable-host-preparation-v1',endpoint:checked.endpoint,configurationFingerprint:result.configurationFingerprint},null,2)+'\n',{flag:'wx',mode:0o600});
 return{directory,endpoint:checked.endpoint,configurationFingerprint:result.configurationFingerprint,status:'prepared-not-uploaded'};
}
module.exports={prepareHostedTest};
if(require.main===module){try{if(process.argv.length!==4)throw Error('Usage: node prepare-hosted-test.cjs <new-absolute-directory> <render-hostname>');console.log(JSON.stringify(prepareHostedTest(process.argv[2],process.argv[3]),null,2));}catch(error){console.error(error.message);process.exitCode=1;}}
