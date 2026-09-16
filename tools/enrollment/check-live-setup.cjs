'use strict';
const fs=require('node:fs'),path=require('node:path'),{createPublicKey}=require('node:crypto');
const {exportComputer}=require('./export-computer.cjs');
const {createFirstPhoneStore}=require('./shared/first-phone-store.cjs');
function check(root){
 root=path.resolve(root);exportComputer(root);
 const stored=JSON.parse(fs.readFileSync(path.join(root,'desktop/.keyless/web-browser-client.json'),'utf8'));
 const records=Array.isArray(stored)?stored:[stored];
 if(records.length!==1||records[0].version!==1||records[0].origin!=='http://localhost:4000'||typeof records[0].clientId!=='string'||!records[0].clientId)throw Error('Exactly one valid local browser registration is required.');
 const jwk=records[0].publicKeyJwk;
 if(!jwk||jwk.kty!=='EC'||jwk.crv!=='P-256'||'d' in jwk)throw Error('Registered public P-256 browser key required.');
 createPublicKey({key:jwk,format:'jwk'});
 const occupied=createFirstPhoneStore(path.join(root,'web-demo/.keyless')).hasIdentity();
 return {authority:'valid',browserRegistration:'valid',firstPhoneSetup:occupied?'blocked-existing-trust':'eligible',changed:false};
}
if(require.main===module){try{if(process.argv.length!==3)throw Error('Usage: node check-live-setup.cjs PATH_TO_KEYLESS');console.log(JSON.stringify(check(process.argv[2]),null,2));}catch(error){console.error(error.message);process.exitCode=1;}}
module.exports={check};
