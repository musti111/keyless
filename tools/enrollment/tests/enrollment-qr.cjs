const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os'),vm=require('node:vm');
const {createRequire}=require('node:module');
const mobile=createRequire(require('node:path').resolve(process.env.KEYLESS_TEST_DEPENDENCY_ROOT||require('node:path').resolve(__dirname,'../../..'),'mobile/package.json')),desktop=createRequire(require('node:path').resolve(process.env.KEYLESS_TEST_DEPENDENCY_ROOT||require('node:path').resolve(__dirname,'../../..'),'desktop/package.json'));
const ts=mobile('typescript'),qr=desktop('qrcode');
const {writeRequestQr}=require('../shared/request-qr.cjs');
const exportsQr={};vm.runInNewContext(ts.transpileModule(fs.readFileSync(path.join(__dirname,'../../../mobile/src/crypto/enrollment-qr.ts'),'utf8'),
 {compilerOptions:{module:ts.ModuleKind.CommonJS}}).outputText,{exports:exportsQr});
(async()=>{
 const request={type:'keyless-enrollment-request-v1',context:{expiresAt:Date.now()+300000,nonce:'fixture',origin:'http://localhost:4000'},signature:'fixture-signature'};
 const encoded=JSON.stringify(request);
 assert(exportsQr.isEnrollmentQr(encoded));
 for(const wrong of ['exp+mobile://development-client','{}','null','{bad',JSON.stringify({type:'keyless-pairing',version:1,pairingId:'id'}),JSON.stringify({type:'keyless-local-authority-transfer-v1'}),'x'.repeat(4097)])assert(!exportsQr.isEnrollmentQr(wrong));
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),'keyless-qr-test-'));
 let calls=0;
 const filename=await writeRequestQr(request,directory,{toString:async(data,options)=>{calls++;assert.equal(data,encoded);return qr.toString(data,options);}});
 assert.equal(calls,1);const html=fs.readFileSync(filename,'utf8');assert(html.includes('<svg'));assert(html.includes('default-src'));assert(!html.includes('<script'));
 await assert.rejects(writeRequestQr(request,directory,qr)); // Existing QR cannot silently change.
 await assert.rejects(writeRequestQr({...request,signature:'a'.repeat(5000)},directory,qr));
 console.log('PASS: setup QR receives the exact request bytes; real SVG generated locally; wrong QR categories and oversized input rejected; existing page cannot be overwritten.');
 console.log('Scope: QR generation and recognition only. Cryptographic verification is covered by enrollment-request.cjs; physical scanning remains a device check.');
})().catch(error=>{console.error(error);process.exitCode=1;});
