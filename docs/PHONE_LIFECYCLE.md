# Phone lifecycle implementation checkpoint

2026-09-16: the user reports the real iPhone sign-in, signed-in page refresh, sign-out and signed-out refresh checks passed with the rehearsal's enrolled pin. Ordinary operation was restored using the normal Windows launcher. The physical iPhone, registered browser and local terminal recovery-setup rehearsal subsequently passed. It is not live recovery.

The current scope is one person per browser profile. Shared-laptop account selection and shared-phone identities are deferred.

## 1. Enrollment and sign-in

The first-phone command requires a provisioned computer authority, the phone's independently verified computer pin, and an existing registered browser. It refuses any existing phone trust entry. Additional-phone enrollment has passed with one physical authorizing phone and a simulated new phone; two physical phones and live addition remain untested.

The next physical check runs the real Web Demo using the public phone pin produced by a first-phone rehearsal. This verifies enrollment-to-sign-in without replacing ordinary phone trust. It uses the existing backend and creates ordinary authentication records there; it is not an isolated backend or a fresh-install onboarding test.

In a dedicated Windows terminal, stop the normal Windows launcher and run:

```powershell
cd C:\Users\musty\keyless
node tools/enrollment/rehearse-real-browser.cjs C:\Users\musty\keyless
```

Complete the browser and phone ceremony. After PASS, press Ctrl+C and use the disposable directory printed by that run:

```powershell
node tools/enrollment/test-enrolled-signin.cjs "PASTE_DISPOSABLE_DIRECTORY_HERE"
```

Keep the Mac development server running. In the registered Chrome profile, open http://localhost:4000. The page must show the temporary-trust test notice. Sign in with the iPhone, refresh and confirm it remains signed in, then choose **Finished — sign out** and refresh to confirm it remains signed out.

Stop the test launcher with Ctrl+C, then start the normal Windows launcher. The test's trust override is passed only to its child processes; it does not edit environment files or ordinary trust. Temporary public trust is retained for inspection.

## 2. Everyday use

Web Demo now has a same-origin POST sign-out endpoint that deletes the server session. The page restores an existing session on reload, checks it every 15 seconds while signed in, and rechecks on returning to the tab. Failed sign-out stays visible as a failure; a late session response cannot undo the sign-out display.

Each session records the credential and exact key that verified the phone approval. Session access and repeated redemption check current protected phone trust. Removed or changed keys and unreadable trust invalidate the session. Pending approvals are checked against current trust as well. These checks protect the Web Demo session; every future protected application endpoint must enforce the same authorization.

Initial computer/browser provisioning and copied enrollment responses still need usability work. This checkpoint does not make installation terminal-free.

## 3. Lost phone, revocation, and recovery

Agreed direction: an offline recovery code is the recovery credential; email can deliver alerts and instructions. Email alone will not reset the account. No email service is configured and no messages are sent.

Required before enabling recovery:

- Provision a high-entropy recovery code only after authenticated enrollment or approval by an already trusted phone. Require the user to save it before reporting recovery as available.
- Store a verifier in protected local configuration, never the plaintext code or an untrusted backend record. Never log the code or put it in a URL.
- Bind recovery approval to the new phone key, application, origin, registered browser, computer and expiring transaction. Require new-phone key possession and explicit local confirmation.
- Consume the code once, invalidate the lost phone's trust and sessions, and issue a replacement recovery code. Specify and test crash/retry behaviour so a partial write cannot reuse an old code or silently restore trust.
- Support emergency phone revocation independently of signing in on the lost phone. Define the authorization and last-phone lockout behaviour before exposing a command.
- If both phone and recovery code are lost, remain locked; a laptop-only or email-only reset is not a fallback.

## Recovery setup rehearsal

Implemented for disposable test stores: 192-bit OS-random recovery codes with scope-bound salted SHA-256 verifiers; distinct phone and registered-browser signatures; signed computer requests; five-minute expiry; a five-attempt local setup-code budget; and a dedicated terminal save-confirmation prompt. The recovery secret is not sent to the browser or phone and is not saved in the trust document. The mobile approval explicitly enables recovery and requires strong biometrics before reading its private key.

The persistence adapter writes phone trust and recovery metadata in one atomic replacement while holding the same cooperating-writer lock as additional-phone setup. Fixture tests cover one-time code consumption, replacing only the lost phone, preserving other phones, concurrent recovery attempts, and failure before commit. This adapter is not an authorization API; no live replacement command calls it.

On the updated iPhone, use **M → Review phone setup → Set up recovery**. Stop the Windows launcher, keep Mac Expo running, and run in Windows:

```powershell
cd C:\Users\musty\keyless
node tools/enrollment/rehearse-recovery-setup.cjs C:\Users\musty\keyless 58a6a57a-f7f3-48cf-af09-3a1fed6442df
```

Open the printed localhost recovery URL in the registered Chrome profile. Scan its QR with Set up recovery, approve on the phone, paste the signed approval into the page, and enter the short local setup code printed by the terminal. After browser verification, the terminal displays a **test recovery code**. Save that code separately and enter the exact `saved ...` confirmation printed there. Do not paste the recovery code into the browser or chat. A PASS confirms only disposable recovery setup. Stop with Ctrl+C and restore the normal Windows launcher.

The live authority is not silently broadened: the rehearsal clones its public configuration with a recovery purpose only in memory and writes only a temporary public trust copy. A separately authorized live recovery authority, new-phone recovery approval/transport, emergency revocation UI, and email delivery remain unfinished. Additional-phone and recovery persistence now share one validator, revision check and cooperating-writer lock. Adding a phone preserves recovery verifiers; duplicate recovery IDs are rejected. Tests cover adding before and after recovery and six competing add/recovery processes. This storage compatibility does not enable live recovery.

The atomic replacement is not a claim of power-loss durability or protection against a hostile local filesystem administrator. Restoring an old trust backup can also restore an old verifier; deployment needs protected backup/rollback handling before production use. No live recovery code has been issued by this work.

## 2026-09-17 checkpoint

The disposable replacement rehearsal is implemented: registered browser proof, simulated replacement-phone proof, scoped desktop proof, hidden local recovery-code input and explicit replacement-code save confirmation. It removes the old pin and consumes its verifier in the disposable result only. The user completed the physical registered-browser replacement rehearsal and reported PASS. See [replacement rehearsal](../tools/enrollment/RECOVERY_REPLACEMENT.md). All 31 enrollment test files passed.

Live deployment, physical replacement-phone approval and emergency revocation remain unfinished. The original rehearsal source is retained, so rerunning from that source does not demonstrate protection against restoring old backups.

## Live prototype commands and remaining device verification

2026-09-17: live setup, emergency revocation, and replacement commands are implemented. The live command requires an explicit --live argument, an existing browser and desktop key, and local confirmations. No live code has been issued by the assistant; activation requires the user’s physical phone approval and private save confirmation.

Stop the Windows launcher before each command (these local ceremonies use port 4000). Keep the Mac development server running for phone approval.

```powershell
node tools/enrollment/manage-phone.cjs C:\Users\musty\keyless setup 58a6a57a-f7f3-48cf-af09-3a1fed6442df --live
```

On first use confirm the new recovery purpose, then open the printed URL in registered Chrome. Use the existing phone’s Set up recovery scanner, submit the public approval and short setup code, and save the LIVE recovery code privately in the terminal. Finish its exact saved confirmation. Existing test codes are never promoted. Setup can also rotate a code while the phone remains available.

For an actually lost phone (do not use as a casual device test):

```powershell
node tools/enrollment/manage-phone.cjs C:\Users\musty\keyless revoke LOST_CREDENTIAL_ID --live
node tools/enrollment/manage-phone.cjs C:\Users\musty\keyless recover LOST_CREDENTIAL_ID --live
```

Run each separately. Revocation requires the saved recovery code, registered browser proof and explicit terminal confirmation, but no lost-phone approval. It records the disabled key and keeps its recovery verifier, including when this is the last phone. Replacement uses a different phone identity, a fresh signed request approved with that phone’s biometrics, the registered browser, desktop and recovery code. It rotates the code atomically and retains the old key’s revocation record to prevent re-adding it. Copy the new phone’s public candidate JSON from Recover onto this phone into the terminal. Independently verify this computer on the new phone through Computer setup trust before approving its QR. After replacement, pair the new phone to the computer through the existing signed pairing flow so the backend can route ordinary sign-in requests. Do not reset the only working phone to manufacture a second identity.

Restart the Windows launcher after a ceremony. Revocation is scoped to Web Demo protected access on this computer; it does not delete the phone’s backend credential or claim to revoke unrelated applications. Web Demo rechecks disabled keys on every session access and pending redemption; its page polls every 15 seconds. No email is sent.

Automated checks cover the actual mobile crypto with mocked native authentication, real browser WebCrypto/HTTP, isolated server/SQLite routes, mixed storage races and code rotation. Only one physical iPhone is available: new-phone hardware approval, fresh-install pairing after replacement and live activation remain user checks. Backup rollback protection and production security review remain separate release blockers.
