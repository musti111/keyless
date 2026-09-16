'use strict';
const readline = require('node:readline');

// Dedicated interactive setup terminal only. Never attach this to HTTP input or
// a shared launcher console with other stdin readers. No remote approval flag.
function createLocalEnrollmentPrompt({input=process.stdin, output=process.stdout, now=Date.now, operation='first-phone'}={}) {
  if(!['first-phone','add-phone'].includes(operation))throw Error('Invalid local operation');
  let busy=false;
  return async function confirmCandidate(candidate, signal) {
    if (busy || input.isTTY !== true || output.isTTY !== true || signal?.aborted) return false;
    const fingerprint=candidate.phoneFingerprintSha256;
    const remaining=candidate.expiresAt-now();
    if (!/^[a-f0-9]{64}$/.test(fingerprint) || !Number.isSafeInteger(remaining) || remaining<=0 || remaining>300000) return false;
    // Render all external labels as escaped data, never terminal control sequences.
    const display=value=>JSON.stringify(String(value)).replace(/[\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g,
      char=>'\\u'+char.charCodeAt(0).toString(16).padStart(4,'0'));
    const fields=['origin','appId','desktopDeviceId','credentialId'];
    if(operation==='add-phone'){
      if(candidate.operation!=='add-phone'||!/^[a-f0-9]{64}$/.test(candidate.trustRevision))return false;
      fields.push('authorizingCredentialId');
    }
    if(fields.some(key=>typeof candidate[key]!=='string'||candidate[key].length>256)) return false;
    busy=true;
    return new Promise(resolve=>{
      let settled=false, timer;
      const rl=readline.createInterface({input,output,terminal:false});
      function finish(approved) {
        if(settled)return;
        settled=true;clearTimeout(timer);signal?.removeEventListener('abort',abort);
        rl.removeListener('line',answer);rl.removeListener('close',closed);
        input.removeListener('error',closed);output.removeListener('error',closed);
        rl.close();busy=false;resolve(approved);
      }
      const abort=()=>finish(false), closed=()=>finish(false);
      const expected=(operation==='add-phone'?'add ':'approve ')+fingerprint.slice(-8);
      const answer=line=>finish(!signal?.aborted && now()<candidate.expiresAt && line.trim()===expected);
      rl.on('line',answer);rl.once('close',closed);
      input.once('error',closed);output.once('error',closed);
      signal?.addEventListener('abort',abort,{once:true});
      timer=setTimeout(abort,remaining);
      try {
        output.write((operation==='add-phone'?'\nKeyless: ADD an additional trusted phone\nExisting phones will remain trusted.\nAuthorizing phone: '+display(candidate.authorizingCredentialId)+'\n':'\nKeyless: approve this phone for first enrollment\n')+
          'Website: '+display(candidate.origin)+'\nApplication: '+display(candidate.appId)+
          '\nComputer ID: '+display(candidate.desktopDeviceId)+'\nPhone credential: '+display(candidate.credentialId)+
          '\nPhone public-key fingerprint (SHA-256):\n'+fingerprint.match(/.{8}/g).join(' ')+'\n'+
          'Compare the complete fingerprint with Phone identity in Keyless on your phone.\n'+
          'If it matches and you started setup, type "'+expected+'". Any other answer cancels.\n> ');
      } catch {finish(false);}
      if(signal?.aborted)finish(false);
    });
  };
}
module.exports={createLocalEnrollmentPrompt};
