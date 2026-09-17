# Disposable lost-phone recovery rehearsal

The physical iPhone recovery-setup rehearsal passed. This next rehearsal uses
that saved test verifier and a simulated replacement phone, with the actual
registered Chrome key and local desktop signer. No second phone is required.

Stop the Windows launcher to free port 4000. Run in a dedicated Windows terminal:

```powershell
node tools/enrollment/rehearse-recovery-replacement.cjs C:\Users\musty\keyless C:\Users\musty\AppData\Local\Temp\keyless-recovery-rehearsal-wdX0ZM
```

Use your own recovery-setup temporary directory if different. Open the printed
URL in the registered Chrome profile and click Continue. Enter the saved test
recovery code at the terminal's hidden prompt. Save the new test code privately,
then type the exact replacement confirmation printed there. Never enter either
recovery code in the browser, command arguments, or chat.

The operation binds a fresh five-minute transaction to the recovery record,
current trust revision, replacement key, registered browser, application,
origin and desktop. It verifies replacement-phone, browser and desktop proofs,
then requires the local code and explicit confirmation. Code consumption and
replacement commit in one write. The result checks that the old key and old
verifier are absent, the old code fails against the new verifier, and unrelated
phone entries remain. The new simulated private key is not persisted.

The source test store is retained unchanged; a fresh disposable copy is used.
Repeating against that original source deliberately reproduces the original
state, so this does **not** establish rollback resistance. No live recovery
authority is provisioned, no live pins or database are modified, and no live
session is revoked by this rehearsal. Physical replacement-phone testing and
live recovery deployment remain pending. A simulated phone proof does not test
mobile biometric approval.

Press Ctrl+C and restart `node scripts/start-keyless.cjs` when finished.

Automated coverage: recovery-replacement.cjs, recovery-replacement-http.cjs,
private-terminal-input.cjs, plus existing recovery-store tests. The HTTP test
executes the actual browser script with non-exportable WebCrypto signing keys.
