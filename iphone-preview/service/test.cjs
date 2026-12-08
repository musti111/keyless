const c=require('node:crypto'),assert=require('node:assert/strict'),origin='https://beta.example.org';
let time=Date.now();
const route=require('./server.cjs')(origin,()=>time),headers={origin,'content-type':'application/json'};
function start(){
 const [,x,cookie]=route('POST','/start',headers,{});
 const h={...headers,cookie:cookie.split(';')[0]};
 return {payload:x.payload,h,status:()=>route('GET','/status',h)[1]};
}
function proof(s){
 const {publicKey,privateKey}=c.generateKeyPairSync('ed25519');
 return {key:Buffer.from(publicKey.export({format:'jwk'}).x,'base64url').toString('base64'),nonce:JSON.parse(s.payload).nonce,signature:c.sign(null,Buffer.from(s.payload),privateKey).toString('base64')};
}
const approve=b=>route('POST','/approve',headers,b)[0];
const a=start(),b=start(),p=proof(a);
assert.equal(approve({...p,nonce:proof(b).nonce}),403);
assert.equal(approve(p),200);assert.equal(approve(p),409);
assert.equal(b.status().state,'waiting');
assert.equal(approve(proof(b)),200);assert.notEqual(a.status().account,b.status().account);
const d=start();route('POST','/logout',d.h,{});assert.equal(approve(proof(d)),409);
const e=start();time+=61000;assert.equal(approve(proof(e)),409);
time+=300000;assert.equal(a.status().state,'signed out');
assert.equal(route('POST','/start',{...headers,origin:'https://other.example'},{} )[0],403);
console.log('PASS: signature binding, isolation, replay, cancellation, expiry, browser origin');
