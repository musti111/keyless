'use strict';
const fs=require('node:fs'),path=require('node:path'),{spawnSync}=require('node:child_process');
let passed=0;for(const file of fs.readdirSync(path.join(__dirname,'tests')).filter(name=>name.endsWith('.cjs')).sort()){
 const result=spawnSync(process.execPath,[path.join(__dirname,'tests',file)],{encoding:'utf8',timeout:60000});
 if(result.status!==0){console.error('FAIL '+file);console.error(result.stdout||'');console.error(result.stderr||result.error?.message||'');process.exit(1);}
 console.log('PASS '+file);passed++;
}
console.log(passed+' enrollment test files passed.');
