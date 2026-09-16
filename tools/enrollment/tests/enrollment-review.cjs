const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm'),path=require('node:path');
const {createRequire}=require('node:module'),ts=createRequire(require('node:path').resolve(process.env.KEYLESS_TEST_DEPENDENCY_ROOT||require('node:path').resolve(__dirname,'../../..'),'mobile/package.json'))('typescript');
const code=ts.transpileModule(fs.readFileSync(path.join(__dirname,'../../../mobile/src/crypto/enrollment-review.ts'),'utf8'),{compilerOptions:{module:ts.ModuleKind.CommonJS}}).outputText;
function fixture(){let cancelled=0,resolveOpen,resolveApprove;const exports={};const candidate={credentialId:'phone',publicKey:'public'};
 const verified={request:{transactionId:'tx'},cancel:()=>cancelled++,approve:()=>new Promise(resolve=>resolveApprove=resolve)};
 vm.runInNewContext(code,{exports,require:()=>({reviewPinnedEnrollmentRequest:()=>new Promise(resolve=>resolveOpen=resolve)})});
 return {review:exports.createEnrollmentReview(),cancelled:()=>cancelled,open:()=>resolveOpen(verified),approve:()=>resolveApprove({candidate,phoneSignature:'signature'})};}
(async()=>{
 let f=fixture(),pending=f.review.open('request');f.review.cancel();f.open();await assert.rejects(pending);assert.equal(f.cancelled(),1);
 f=fixture();pending=f.review.open('request');f.open();await pending;await assert.rejects(f.review.approve('other'));
 pending=f.review.approve('tx');f.review.cancel();f.approve();await assert.rejects(pending);
 f=fixture();pending=f.review.open('request');f.open();await pending;await assert.rejects(f.review.open('replacement'));
 pending=f.review.approve('tx');f.approve();const result=JSON.parse(await pending);assert.equal(result.type,'keyless-enrollment-phone-response-v1');assert.equal(result.transactionId,'tx');assert(!('status' in result));
 console.log('PASS: review cancellation during pin lookup or biometric approval suppresses proof; wrong transaction and review replacement refused; response is a proof, not an enrollment receipt.');
})().catch(error=>{console.error(error);process.exitCode=1;});
