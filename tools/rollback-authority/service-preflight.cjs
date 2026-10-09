'use strict';
const fs=require('node:fs'),path=require('node:path'),c=require('node:crypto'),{DatabaseSync}=require('node:sqlite');
const {reviewServiceConfig}=require('./service-config.cjs'),p=require('./protocol.cjs');
function regular(file,max){if(!path.isAbsolute(file))throw Error('Absolute path required');const stat=fs.lstatSync(file);if(!stat.isFile()||stat.isSymbolicLink()||stat.size>max)throw Error('Invalid service file');return fs.readFileSync(file);}
function servicePreflight({configFile,keyFile,databaseFile,allowPending=false}){
  const reviewed=reviewServiceConfig(JSON.parse(regular(configFile,4096).toString('utf8')));
  const key=c.createPrivateKey(regular(keyFile,4096));
  if(key.asymmetricKeyType!=='ed25519'||c.createPublicKey(key).export({type:'spki',format:'pem'})!==reviewed.config.publicKey)throw Error('Service key does not match pinned configuration');
  // Existence checked separately: never let SQLite create a missing database.
  const stat=fs.lstatSync(databaseFile);if(!path.isAbsolute(databaseFile)||!stat.isFile()||stat.isSymbolicLink())throw Error('Existing database required');
  const db=new DatabaseSync(databaseFile,{readOnly:true});
  try{
    if(db.prepare('PRAGMA user_version').get().user_version!==2)throw Error('Unsupported authority history schema');
    const settings=db.prepare('SELECT audience FROM settings').all();
    if(settings.length!==1||settings[0].audience!==reviewed.config.audience)throw Error('Wrong database audience');
    const rows=db.prepare('SELECT scope,state,policy FROM anchors').all();
    if(rows.length!==1||rows[0].scope!==reviewed.config.scope||!rows[0].policy)throw Error('One proof-verifying fixture scope required');
    const state=JSON.parse(rows[0].state),policy=JSON.parse(rows[0].policy);
    if(state.scope!==reviewed.config.scope||!['active',...(allowPending?['pending']:[])].includes(state.phase)||!Number.isSafeInteger(state.generation)||state.generation<0||p.hash(policy.document)!==state.revision)throw Error('Database needs reconciliation');
    if(state.phase==='pending'&&(!state.nextPolicy||p.hash(state.nextPolicy.document)!==state.nextRevision||!state.transactionId||!state.bundleHash))throw Error('Pending database needs reconciliation');
    for(const table of ['recovery_keys','revisions','transactions','nonces'])db.prepare('SELECT * FROM '+table+' LIMIT 0').all();
    return{status:'private-test-preflight-passed',endpoint:reviewed.config.endpoint,scope:reviewed.config.scope,phase:state.phase,generation:state.generation,configurationFingerprint:reviewed.configurationFingerprint};
  }finally{db.close();}
}
module.exports={servicePreflight};
if(require.main===module){try{if(process.argv.length!==5)throw Error('Usage: node service-preflight.cjs <public-config.json> <private-key.pem> <authority.sqlite>');console.log(JSON.stringify(servicePreflight({configFile:process.argv[2],keyFile:process.argv[3],databaseFile:process.argv[4]}),null,2));}catch(error){console.error(error.message);process.exitCode=1;}}
