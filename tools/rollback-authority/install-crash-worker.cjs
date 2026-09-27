'use strict';
// Test worker: RPC stays in the parent; no private keys are sent to this process.
const {durableInstall}=require('./durable-install.cjs');
const [directory,scope,phase]=process.argv.slice(2);
let sequence=0;const waiting=new Map();
process.on('message',message=>{const item=waiting.get(message.id);if(!item)return;waiting.delete(message.id);message.error?item.reject(Error(message.error)):item.resolve(message.state);});
const client={call:(action,args)=>new Promise((resolve,reject)=>{const id=++sequence;waiting.set(id,{resolve,reject});process.send({id,action,args});})};
const store=durableInstall(directory,scope,client);
store.resume(current=>{if(current===phase)process.exit(17);}).then(()=>process.exit(18),()=>process.exit(19));
