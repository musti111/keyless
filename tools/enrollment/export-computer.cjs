'use strict';
const fs=require('node:fs'),path=require('node:path'),{createPublicKey,createHash}=require('node:crypto');
function exportComputer(root){
 const pin=JSON.parse(fs.readFileSync(path.join(root,'web-demo','.keyless','trusted-enrollment-desktop.json'),'utf8'));
 if(pin.version!==1||pin.purpose!=='keyless-local-first-phone-enrollment-v1'||pin.appId!=='web-demo'||pin.origin!=='http://localhost:4000')throw Error('Invalid local enrollment authority');
 if(typeof pin.publicKey!=='string'||!pin.publicKey.startsWith('-----BEGIN PUBLIC KEY-----'))throw Error('Public key required');
 const key=createPublicKey(pin.publicKey);if(key.asymmetricKeyType!=='ed25519')throw Error('Invalid desktop public key');
 const fingerprint=createHash('sha256').update(key.export({format:'der',type:'spki'})).digest('hex');
 if(fingerprint!==pin.publicKeyFingerprintSha256Spki)throw Error('Local fingerprint mismatch');
 if(typeof pin.desktopDeviceId!=='string'||!pin.desktopDeviceId.trim()||pin.desktopDeviceId.length>256)throw Error('Invalid computer ID');
 const transfer={type:'keyless-local-authority-transfer-v1',authority:{desktopDeviceId:pin.desktopDeviceId,
  publicKey:Buffer.from(key.export({format:'jwk'}).x,'base64url').toString('base64'),appId:pin.appId,origin:pin.origin}};
 return {transfer,fingerprint};
}
if(require.main===module){try{if(process.argv.length!==3)throw Error('Usage: node export-computer.cjs PATH_TO_KEYLESS');const result=exportComputer(path.resolve(process.argv[2]));console.log('Website: '+result.transfer.authority.origin+'\nComputer ID: '+result.transfer.authority.desktopDeviceId+'\nCompare this fingerprint on your phone:\n'+result.fingerprint.match(/.{8}/g).join(' ')+'\n\nPublic setup transfer (copy the next line):\n'+JSON.stringify(result.transfer));}catch(e){console.error(e.message);process.exitCode=1;}}
module.exports={exportComputer};
