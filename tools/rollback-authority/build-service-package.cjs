'use strict';
// Copy an explicit runtime allowlist. Never copy repository credentials/data.
const fs=require('node:fs'),path=require('node:path'),c=require('node:crypto');
const runtime=['authority.cjs','protocol.cjs','server.cjs','tls-server.cjs','repo-path.cjs','recovery-verifier.cjs','revocation-verifier.cjs','lifecycle-verifier.cjs','service-config.cjs','service-preflight.cjs','start-test-service.cjs','provision-test-service.cjs','render-handler.cjs','start-render-test.cjs','phone-proof.cjs','browser-signin.cjs'];
const shared=['recovery-code.cjs','recovery-setup-session.cjs','additional-phone-proof.cjs'];
function buildServicePackage(destination){
  if(!path.isAbsolute(destination)||fs.existsSync(destination))throw Error('A new absolute output directory is required');
  const repo=require('./repo-path.cjs'), files=[];
  for(const file of runtime)files.push(['tools/rollback-authority/'+file,path.join(__dirname,file)]);
  for(const file of shared)files.push(['tools/enrollment/shared/'+file,path.join(repo,'tools/enrollment/shared',file)]);
  // Check every input before creating output, including accidental links.
  for(const [,source]of files){const stat=fs.lstatSync(source);if(!stat.isFile()||stat.isSymbolicLink())throw Error('Unexpected source');}
  fs.mkdirSync(destination,{recursive:true});const manifest=[];
  for(const [relative,source]of files){const target=path.join(destination,relative);fs.mkdirSync(path.dirname(target),{recursive:true});const bytes=fs.readFileSync(source);fs.writeFileSync(target,bytes,{flag:'wx'});manifest.push({path:relative,sha256:c.createHash('sha256').update(bytes).digest('hex')});}
  fs.writeFileSync(path.join(destination,'manifest.json'),JSON.stringify({type:'keyless-private-test-package-v1',files:manifest},null,2)+'\n',{flag:'wx'});
  return{directory:destination,files:manifest.length};
}
module.exports={buildServicePackage};
if(require.main===module){try{if(process.argv.length!==3)throw Error('Usage: node build-service-package.cjs <new-absolute-directory>');console.log(JSON.stringify(buildServicePackage(process.argv[2]),null,2));}catch(error){console.error(error.message);process.exitCode=1;}}
