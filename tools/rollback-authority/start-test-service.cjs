'use strict';
const fs=require('node:fs'),path=require('node:path'),c=require('node:crypto');
const {servicePreflight}=require('./service-preflight.cjs'),{openAuthority}=require('./authority.cjs'),{serveTlsAuthority}=require('./tls-server.cjs'),p=require('./protocol.cjs');
function read(file){if(!path.isAbsolute(file))throw Error('Absolute path required');const stat=fs.lstatSync(file);if(!stat.isFile()||stat.isSymbolicLink()||stat.size>16384)throw Error('Invalid runtime file');return fs.readFileSync(file);}
async function startTestService(spec){
  p.exact(spec,'configFile,keyFile,databaseFile,tlsKeyFile,tlsCertFile,accessTokenFile');
  const status=servicePreflight({...spec,allowPending:true});
  const config=JSON.parse(read(spec.configFile)),hostname=new URL(config.endpoint).hostname;
  const cert=read(spec.tlsCertFile),tlsKey=read(spec.tlsKeyFile),certificate=new c.X509Certificate(cert);
  if(!certificate.checkHost(hostname)||Date.now()<Date.parse(certificate.validFrom)||Date.now()>=Date.parse(certificate.validTo))throw Error('TLS certificate does not match endpoint or validity period');
  if(!certificate.checkPrivateKey(c.createPrivateKey(tlsKey)))throw Error('TLS key mismatch');
  const token=read(spec.accessTokenFile).toString('utf8').trim();if(!/^[a-f0-9]{64}$/.test(token))throw Error('Invalid access token');
  const authority=openAuthority(spec.databaseFile,c.createPrivateKey(read(spec.keyFile)));
  try{
    const server=await serveTlsAuthority({authority,key:tlsKey,cert,hostname,accessToken:token});
    let stopping;
    return{info:{...status,bindAddress:'127.0.0.1',port:server.address().port,mode:'local-disposable-test'},
      stop(){if(!stopping)stopping=new Promise(resolve=>{server.close(()=>{authority.close();resolve();});server.closeAllConnections();});return stopping;}};
  }catch(error){authority.close();throw error;}
}
module.exports={startTestService};
if(require.main===module){(async()=>{if(process.argv.length!==3)throw Error('Usage: node start-test-service.cjs <absolute-runtime-spec.json>');
 const service=await startTestService(JSON.parse(read(process.argv[2])));
 console.log(JSON.stringify(service.info));
 for(const signal of ['SIGINT','SIGTERM'])process.once(signal,()=>{service.stop().catch(()=>{process.exitCode=1;});});
})().catch(error=>{console.error(error.message);process.exitCode=1;});}
