'use strict';
const fs=require('node:fs'),path=require('node:path'),c=require('node:crypto');
const {initializeFixture}=require('./authority.cjs'),{reviewServiceConfig}=require('./service-config.cjs'),p=require('./protocol.cjs');
function provisionTestService(directory,endpoint,clientDirectory=directory){
  if(!path.isAbsolute(directory)||fs.existsSync(directory))throw Error('New absolute test directory required');
  const service=c.generateKeyPairSync('ed25519'),desktop=c.generateKeyPairSync('ed25519'),phone=c.generateKeyPairSync('ed25519'),browser=c.generateKeyPairSync('ec',{namedCurve:'prime256v1'}),issuer=c.generateKeyPairSync('ed25519');
  const pem=key=>key.export({type:'spki',format:'pem'}),secret=key=>key.export({type:'pkcs8',format:'pem'});
  const scope='fixture:'+c.randomUUID(),audience='fixture:'+c.randomUUID(),clientId='fixture-desktop',credentialId='fixture-phone';
  const config={type:'keyless-authority-config-candidate-v1',audience,scope,endpoint,publicKey:pem(service.publicKey)};
  const reviewed=reviewServiceConfig(config);
  const application={appId:'fixture-app',origin:'https://app.example.test',desktopDeviceId:'fixture-computer'};
  const document=JSON.stringify({version:1,credentials:[{credentialId,publicKey:Buffer.from(phone.publicKey.export({format:'jwk'}).x,'base64url').toString('base64')}]});
  fs.mkdirSync(directory,{mode:0o700});
  const write=(name,value)=>fs.writeFileSync(path.join(directory,name),value,{flag:'wx',mode:0o600});
  write('public-config.json',JSON.stringify(reviewed.config,null,2)+'\n');
  write('service-key.pem',secret(service.privateKey));write('access-token.txt',c.randomBytes(32).toString('hex'));
  initializeFixture(path.join(directory,'authority.sqlite'),{audience,scope,clientId,clientKey:pem(desktop.publicKey),issuerKey:pem(issuer.publicKey),revision:p.hash(document),
    recoveryPolicy:{document,application,setupCredentialId:credentialId,recoveryId:null,desktopPublicKey:pem(desktop.publicKey),browserPublicKeyJwk:browser.publicKey.export({format:'jwk'})}});
  // Disposable simulator identities are separate from the service's runtime inputs.
  fs.writeFileSync(path.join(clientDirectory,'test-client-private.json'),JSON.stringify({type:'keyless-disposable-client-v1',clientId,application,credentialId,desktopPrivateKey:secret(desktop.privateKey),phonePrivateKey:secret(phone.privateKey),browserPrivateKey:secret(browser.privateKey)},null,2)+'\n',{flag:'wx',mode:0o600});
  return{directory,scope,audience,configurationFingerprint:reviewed.configurationFingerprint};
}
module.exports={provisionTestService};
if(require.main===module){try{if(process.argv.length!==4)throw Error('Usage: node provision-test-service.cjs <new-absolute-directory> <https-endpoint>');console.log(JSON.stringify(provisionTestService(process.argv[2],process.argv[3]),null,2));}catch(error){console.error(error.message);process.exitCode=1;}}
