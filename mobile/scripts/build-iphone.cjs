'use strict';
const fs=require('node:fs'),path=require('node:path'),{spawnSync}=require('node:child_process');
const {validate}=require('./configure-server.cjs');
function buildPlan(root,environment){
  const config=JSON.parse(fs.readFileSync(path.join(root,'app.json'),'utf8'));
  if(config.expo?.ios?.bundleIdentifier!=='com.mustafa.keyless.localtest')throw Error('Unexpected iPhone app identifier. Review identity preservation before building.');
  const line=environment.split(/\r?\n/).filter(l=>/^EXPO_PUBLIC_KEYLESS_SERVER_URL=/.test(l));
  if(line.length!==1)throw Error('Configure exactly one PC address using mobile/scripts/configure-server.cjs.');
  const origin=validate(line[0].slice(line[0].indexOf('=')+1).trim());
  const cli=path.join(path.dirname(require.resolve('expo/package.json',{paths:[root]})),'bin/cli');
  return {cwd:root,args:[cli,'run:ios','--configuration','Release','--device','--no-bundler'],origin,bundleIdentifier:config.expo.ios.bundleIdentifier};
}
function main(){
  if(process.platform!=='darwin')throw Error('Build the iPhone app on your Mac using bash Build-Keyless-iPhone.command.');
  const root=path.resolve(__dirname,'..'),plan=buildPlan(root,fs.readFileSync(path.join(root,'.env.local'),'utf8'));
  if(spawnSync('xcode-select',['-p'],{stdio:'ignore'}).status!==0||spawnSync('xcrun',['--find','xcodebuild'],{stdio:'ignore'}).status!==0)throw Error('Install/open Xcode and select its command-line tools before building.');
  console.log('KEYLESS · IPHONE RELEASE BUILD\nPC server: '+plan.origin+'\nApp: '+plan.bundleIdentifier);
  console.log('Connect and unlock your iPhone. Select it when prompted. Use the same Apple signing team as your existing Keyless app. Do not uninstall Keyless.');
  console.log('This build bundles the app so Metro is not needed afterward. Windows Keyless services and the local network are still required.');
  if(process.argv.includes('--check')){console.log('Build configuration is ready. No build or installation started.');return;}
  const result=spawnSync(process.execPath,plan.args,{cwd:plan.cwd,stdio:'inherit',env:{...process.env,EXPO_PUBLIC_KEYLESS_SERVER_URL:plan.origin}});
  if(result.error||result.status!==0)throw Error('Build did not finish. Check the Xcode/signing error above; keep the existing phone app installed.');
  console.log('Build command completed. Stop the Mac development server, reopen Keyless and verify the phone identity and sign-in.');
}
module.exports={buildPlan};
if(require.main===module)try{main();}catch(error){console.error(error.message);process.exitCode=1;}
