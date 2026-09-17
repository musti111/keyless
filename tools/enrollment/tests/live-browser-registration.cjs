'use strict';
const assert=require('node:assert/strict');
const {singleBrowser}=require('../manage-phone.cjs');
const {fixture}=require('./recovery-setup.cjs');
const {createRecoverySetupSession}=require('../shared/recovery-setup-session.cjs');
const f=fixture(),record=f.options.registeredBrowser;
for(const stored of [record,[record]]){
  assert.equal(singleBrowser(stored),record);
  const session=createRecoverySetupSession({...f.options,registeredBrowser:singleBrowser(stored)});
  assert.equal(session.publicContext.clientId,record.clientId);session.cancel();
}
for(const value of [[],[record,record],null,{},[null],[[record]],{version:2}])assert.throws(()=>singleBrowser(value));
assert.throws(()=>createRecoverySetupSession({...f.options,registeredBrowser:singleBrowser([{...record,origin:'http://evil.test'}])}));
f.session.cancel();
console.log('PASS: live recovery accepts singleton array and object registrations; empty, multiple and invalid registrations fail; scope validation remains enforced.');
