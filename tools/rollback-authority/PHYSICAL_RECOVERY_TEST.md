# Disposable physical-phone recovery setup

This is for the explicitly prepared physical-phone fixture only, pinned to
configuration fingerprint
`f3def6cd015e4aa3c00d189d3451f01831765301d35fa43b4cf8efede3165bc6`.
It does not enroll into or modify a live account. It does not accept the live
recovery code. Desktop and browser simulator keys stay in client-private.
The private phone key never leaves the iPhone.

Install/rebuild the phone before preparing the five-minute request. The new
Hosted Test > Disposable recovery setup screen verifies a separately pinned
test desktop public key, audience, scope and signed generation/recovery binding.
It does not read, replace or trust the live desktop enrollment pin. The virtual
fixture credential ID is deliberately different from the existing local phone
ID: approval requires its public key to match and the existing local ID to stay
unchanged. Both returned signatures bind the fixture record, never a new local ID.

From the repository in Windows PowerShell:

```
node tools/rollback-authority/physical-recovery-setup.cjs "$env:USERPROFILE\keyless-phone-account-test-01" prepare
```

Save the TEST recovery code privately and enter the requested save confirmation.
Do not paste the code into the phone, browser or chat. The command verifies a
fresh signed authority read, then creates RECOVERY-REQUEST.json (public signed
request) and client-private/recovery-draft.json (proof plan; no plaintext code).
Paste the request into the new phone screen, review it and approve biometrics.
Save the returned JSON to phone-response.json in the prepared directory and run:

```
node tools/rollback-authority/physical-recovery-setup.cjs "$env:USERPROFILE\keyless-phone-account-test-01" apply "$env:USERPROFILE\keyless-phone-account-test-01\phone-response.json"
```

The independent setup verifier checks both phone proofs before the approved
plan is saved and flushed. Only then are prepare-setup and finish submitted to
the hosted authority. Expected result: active generation 1, recoveryEnabled true.
Current browser sessions invalidate when the trust generation changes.

If delivery fails after plan creation, use `resume` (same first two arguments,
no response file) to continue that exact transaction, or `verify` to read status.
Do not upload the original generation-zero authority.sqlite again. If the
unsigned draft expires, `restart` verifies the account is still at generation
zero, creates a NEW code and archives the old draft/request after save confirmation.
An existing approved plan cannot be restarted or overwritten.

Automated tests use the actual transpiled mobile signer, independent setup
verifier and SQLite authority: cancellation/expiry/identity protection, wrong
account and signatures, key-byte wiping and lost-reply recovery. Physical
device acceptance is still required. This step enables test recovery; it does
not revoke the phone. Hosted revocation will be a separate explicit operation.
