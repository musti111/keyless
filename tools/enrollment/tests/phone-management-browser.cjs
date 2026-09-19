'use strict';
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm'),assert=require('node:assert/strict');
function element(){return {textContent:'',hidden:false,disabled:false,children:[],handlers:{},append(...nodes){this.children.push(...nodes);},replaceChildren(...nodes){this.children=nodes;},addEventListener(name,fn){this.handlers[name]=fn;},set innerHTML(_){throw Error('Unsafe HTML insertion');}};}
(async()=>{
  const nodes=Object.fromEntries(['phones','status','refresh','logout','signin'].map(id=>[id,element()]));
  let next={status:200,ok:true,json:async()=>({phones:[{credentialId:'<img src=x onerror=alert(1)>',current:true,status:'trusted',recoveryEnabled:true}],scope:'This computer'})};
  const pending=[];
  vm.runInNewContext(fs.readFileSync(path.resolve(__dirname,'../../../web-demo/src/phone-management.js'),'utf8'),{
    document:{hidden:false,getElementById:id=>nodes[id],createElement:()=>element(),addEventListener(){}},setInterval(){},
    fetch:async(route)=>route==='/api/logout'?{ok:true}:next===null?new Promise(resolve=>pending.push(resolve)):next,
  });
  const settle=()=>new Promise(resolve=>setImmediate(resolve));await settle();
  assert.equal(nodes.phones.children.length,1);
  assert.equal(nodes.phones.children[0].children[0].children[1].textContent,'<img src=x onerror=alert(1)>');
  assert.equal(nodes.logout.hidden,false);
  next=null;nodes.refresh.handlers.click();await settle();
  await nodes.logout.handlers.click();assert.equal(nodes.phones.children.length,0);
  pending[0]({ok:true,status:200,json:async()=>({phones:[{credentialId:'stale'}]})});await settle();
  assert.equal(nodes.phones.children.length,0);assert.equal(nodes.status.textContent,'Signed out.');
  next={ok:false,status:401};nodes.refresh.handlers.click();await settle();
  assert.equal(nodes.signin.hidden,false);assert.equal(nodes.phones.children.length,0);
  console.log('PASS: phone page inserts identifiers as text, clears data on sign-out/401 and ignores stale responses after sign-out.');
})().catch(error=>{console.error(error);process.exitCode=1;});
