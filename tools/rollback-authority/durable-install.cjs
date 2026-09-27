'use strict';
// Disposable proof-bound installation journal. No live app imports this module.
const fs=require('node:fs'),path=require('node:path'),{DatabaseSync}=require('node:sqlite');
const p=require('./protocol.cjs');
function durableInstall(directory,scope,client){
  if(!path.isAbsolute(directory)||!/^fixture:[A-Za-z0-9:_-]{1,100}$/.test(scope))throw Error('Fixture required');
  const journal=path.join(directory,'installation.sqlite'),target=path.join(directory,'trusted-phone-keys.json'),stage=path.join(directory,'.durable-next');
  if(fs.existsSync(journal)){const stat=fs.lstatSync(journal);if(!stat.isFile()||stat.isSymbolicLink())throw Error('Invalid journal');}
  const db=new DatabaseSync(journal,{timeout:1000});
  db.exec('PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS installation (id INTEGER PRIMARY KEY CHECK(id=1), plan TEXT NOT NULL);');
  let running=false;
  function read(file){const stat=fs.lstatSync(file);if(!stat.isFile()||stat.isSymbolicLink()||stat.size>1048576)throw Error('Invalid file');return fs.readFileSync(file);}
  function save(plan){
    if(running)throw Error('Installation running');
    p.exact(plan,'scope,action,bundle,nextDocument');
    if(plan.scope!==scope||!['prepare-setup','prepare-recovery','prepare-add-phone','prepare-revocation'].includes(plan.action)||typeof plan.nextDocument!=='string'||Buffer.byteLength(plan.nextDocument)>1048576||JSON.stringify(plan).length>1100000)throw Error('Invalid installation');
    if(plan.bundle?.scope!==scope)throw Error('Wrong scope');
    p.id(plan.bundle.context?.transactionId);p.revision(plan.bundle.context.trustRevision);
    if(!Number.isSafeInteger(plan.bundle.generation)||plan.bundle.generation<0||plan.bundle.generation>=Number.MAX_SAFE_INTEGER)throw Error('Invalid generation');
    const encoded=JSON.stringify(plan);
    db.exec('BEGIN IMMEDIATE');
    try{
      const previous=db.prepare('SELECT plan FROM installation WHERE id=1').get();
      if(previous&&previous.plan!==encoded)throw Error('Existing installation cannot be overwritten');
      if(!previous)db.prepare('INSERT INTO installation VALUES (1,?)').run(encoded);
      db.exec('COMMIT');
    }catch(error){if(db.isTransaction)db.exec('ROLLBACK');throw error;}
  }
  async function resume(checkpoint=()=>{}){
    if(running)throw Error('Installation running');running=true;
    try{
      // SQLite owns the process lock; abrupt exit releases it. No stale lock file.
      db.exec('BEGIN IMMEDIATE');
      const row=db.prepare('SELECT plan FROM installation WHERE id=1').get();
      if(!row)throw Error('No saved installation');
      const plan=JSON.parse(row.plan),bundle=plan.bundle,revision=p.hash(plan.nextDocument),tx=bundle.context.transactionId;
      if(plan.scope!==scope||bundle.scope!==scope)throw Error('Wrong journal scope');
      let state=await client.call('read',{scope});
      if(state.scope!==scope)throw Error('Wrong authority scope');
      if(state.phase==='active'&&state.generation===bundle.generation&&state.revision===bundle.context.trustRevision){
        if(p.hash(read(target))!==state.revision)throw Error('Local trust changed');
        state=await client.call(plan.action,{scope,bundle});
        await checkpoint('prepared');
      }
      const pending=state.phase==='pending'&&state.generation===bundle.generation&&state.transactionId===tx&&state.nextRevision===revision;
      const complete=state.phase==='active'&&state.generation===bundle.generation+1&&state.transactionId===tx&&state.revision===revision;
      if(!pending&&!complete)throw Error('Saved installation does not match authority');
      let installed=false;
      try{installed=p.hash(read(target))===revision;}catch(error){if(error.code!=='ENOENT')throw error;}
      if(!installed){
        // Use only bytes whose hash the authority has approved. A partial stage
        // from a crash is replaced from the durable journal, never trusted.
        if(fs.existsSync(stage)){const stat=fs.lstatSync(stage);if(!stat.isFile()||stat.isSymbolicLink())throw Error('Invalid stage');}
        const fd=fs.openSync(stage,'w',0o600);
        try{fs.writeFileSync(fd,plan.nextDocument);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
        await checkpoint('staged');
        if(p.hash(read(stage))!==revision)throw Error('Changed stage');
        fs.renameSync(stage,target);
      }
      await checkpoint('installed');
      if(pending)state=await client.call('finish',{scope,transactionId:tx,installedRevision:revision});
      if(state.phase!=='active'||state.scope!==scope||state.transactionId!==tx||state.generation!==bundle.generation+1||state.revision!==revision)throw Error('Unconfirmed installation');
      await checkpoint('finished');
      db.exec('COMMIT');return state;
    }catch(error){if(db.isTransaction)db.exec('ROLLBACK');throw error;}
    finally{running=false;}
  }
  return{save,resume,close(){if(running)throw Error('Installation running');db.close();}};
}
module.exports={durableInstall};
