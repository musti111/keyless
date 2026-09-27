# Separate trust authority — disposable service prototype

Repository integration: September 28, 2026. This package contains the separate
authority prototype developed since September 25, including isolated iPhone
review code. It uses generated test identities and is not connected to live trust
or app navigation. Syncing this folder does not enable these features in the
installed iPhone app. Earlier checkpoints below describe development history.

## Run

Use Node 24.20 or newer in the Node 24 series. The full suite uses the repository's
existing mobile and Web Demo dependencies. If missing, run `npm ci` separately
inside `mobile` and `web-demo` first (no new dependency versions are introduced).
From the repository root, on Windows or Mac:

```powershell
node tools/rollback-authority/test.cjs
node tools/rollback-authority/check-mobile-types.cjs
```

The first command runs the full suite; the second typechecks isolated mobile
code including the review screen. Generators recreate ignored fixture files from
the app sources; they do not modify those sources. Tests start servers on random loopback ports, create a
temporary fixture database, and stop the servers afterwards. The database is
retained in the printed temporary directory for inspection. Test private keys
are generated in memory and are not saved. No real credentials or recovery codes
are read. The fixture cannot authenticate to the existing Keyless service.

## Implemented boundary

- Explicit fixture provisioning creates one scope and pins separate desktop and
  approval-issuer public keys. HTTP has no provisioning/reset route. A missing
  database is an error, never a cue to trust the local backup.
- Ed25519 request signatures bind audience, scope, action, arguments, timestamp
  and random nonce. Accepted nonces are recorded transactionally and survive
  restarts. Fresh requests are required for retries. Time tolerance is 30 seconds.
- A separate approval ticket binds the old generation/revision to the next
  revision and transaction. The desktop key cannot mint this ticket.
- Prepare atomically makes the authority pending. Old and new documents both
  fail authorization while pending. No automatic timeout restores old trust.
- Finish names the same transaction and approved digest. Retrying finish does
  not increment twice. Exact historic digests and transaction IDs cannot be reused.
- Signed replies bind the exact request hash. The client pins the authority key,
  requires a fresh reply, and never uses a cached success when the service fails.
- SQLite BEGIN IMMEDIATE transactions serialize independent writers. FULL
  synchronous mode is configured. The tests exercise process-exit rollback;
  this is NOT a hardware power-loss durability certification.
- HTTP accepts only POST /rpc with JSON on loopback, rejects browser Origin and
  unrelated Host headers, limits request size, and returns generic failures.

The test transport deliberately refuses public network URLs and binds only to
127.0.0.1. It is not a production HTTP service. Production requires TLS, service
authentication and key custody, operational limits, monitoring, and an independently
maintained authority database outside the laptop's restore boundary.

## Verification

The Node test runner reports 17 passing tests (one parent and 16 subtests):
fresh signatures, wrong identities/scopes/audiences/timestamps, request and reply
replay, Host/Origin boundary, issuer separation, interrupted prepare, forward-only
resumption, safe retries, restart persistence, abrupt uncommitted process exit,
historic revision refusal, eight competing processes, service outage, and missing
authority refusal. The earlier pure protocol model has 11 separate checks.

## Not yet implemented — do not enable for live accounts

1. The approval issuer is a TEST signer. It does not validate actual Keyless phone,
   browser, desktop, recovery-code, or revocation proofs. Production must validate
   those proofs and the semantic document transition. Merely signing arbitrary
   client-provided digests would let a client restore old trust with changed bytes.
   Test-only domain strings deliberately differ from existing live protocols.
2. Finish proves the authenticated client named the approved digest, not that a
   file reached durable storage. A client storage adapter must stage/fsync/replace
   and resume interrupted writes safely. Authority pending state must never be
   cleared by reverting to old data. Power-loss and storage-failure tests remain.
3. Web Demo's authorization paths and all trust writers must use this boundary.
   The included accepts() helper is a point-in-time check, not a transaction
   covering an entire protected operation. Concurrent revocation ordering must be
   designed when integrating the protected operation. No live routes use it yet.
4. Independent server hosting, authority backup rollback handling, migration,
   key rotation, rate limiting, clock policy, availability, and incident recovery
   are not configured. Restoring BOTH this database and the client backup still
   defeats the guarantee. Local process/database administrators are outside the
   protection of this experiment.
5. Test fixture scope is not the final account/device scope. Multi-user account
   selection and a second physical phone remain separate work.

## Disposable Keyless integration checkpoint

`keyless-integration.test.cjs` now runs the repository's actual replacement session
and recovery store with generated phone, browser and desktop keys. It uses the
existing semantic replacement and recovery-code verification before issuing a
test approval ticket. Six tests pass: invalid phone/browser proofs, wrong recovery
code/local denial, valid rotation with restored-file refusal, interruption after
prepare, interruption after install, and missing/tampered staged bytes.

`staged-store.cjs` adds a disposable client-file adapter: cooperating-writer lock,
exclusive staging, file fsync, prepare before rename, exact-digest resumption and
no fallback on authority outage. Checkpoint exceptions simulate interruptions;
they are not a claim that stale locks after real process termination are handled.
Stale locks deliberately require intervention. A staged file left before prepare
also requires intervention. The parent directory must be controlled by the test
harness; this adapter is not hardened against hostile filesystem replacement.

Run both suites from this directory:

```powershell
node --test authority.test.cjs keyless-integration.test.cjs
```

The integration suite resolves this repository's root automatically; set
KEYLESS_TEST_REPO to another repository root if necessary. All writes go to new
temporary fixtures. The test verifier's disposable file changes before the client
file; it is a validation sandbox, not a second live source of truth.

The test bridge is NOT a deployed remote verifier. It holds the approval issuer
key in the harness and calls the existing local session. Production must validate
the proofs in the independently trusted service, not accept a desktop assertion
that the local checks passed. Revocation, setup, additional-phone operations,
live Web Demo enforcement, safe migration and real crash recovery remain to be
integrated. Existing live recovery stays unchanged.

## Independent recovery verification checkpoint

`prepare-recovery` now verifies existing Keyless desktop, replacement-phone and
browser signatures against authority-held public keys and the current revision.
It validates the replacement record and derives the next document itself, preserving
other phones and recording the old key as revoked. Scopes configured with this
policy reject the earlier issuer-ticket path entirely. Pending policy rotation and
the final revision commit use the same SQLite transaction. Private policy data is
excluded from signed HTTP replies.

`remote-recovery.test.cjs` exercises this path over HTTP. Five additional tests
pass, including a second recovery where the retired code's proof is refused and
the replacement code's proof is accepted. Combined suites: 28 tests passed.

**Experimental protocol change, not a live migration:** the existing v1 verifier
does not supply a remotely verifiable possession signature. The fixture uses
HKDF-SHA-256 with domain-separated salt and fixture scope to derive an Ed25519
seed from an OS-generated 192-bit code, and independently pins its public key.
Old-code, new-code, replacement-phone and browser signatures bind the audience,
scope, generation, complete context and successor recovery public key. Neither
plaintext code is sent to the authority. This is a new, unreviewed protocol with
test-only domains, and requires cryptographic review, provisioning, UI approval
and migration design. It is not available in the installed iPhone app.

The authority public-key verifier is independent of the retained local v1 hash.
The service cannot prove that a submitted v1 hash and successor public key derive
from the same secret. The fixture generates them consistently, but production
must settle on a coherent versioned verifier format, not rely on that fixture
assumption or offer a v1 fallback. Initial policy provisioning is trusted fixture
setup, not a public endpoint or an authenticated enrollment implementation.

The verifier does not prove that a person saw the local confirmation UI; it
verifies possession/signatures. A compromised endpoint and recovery-code theft
remain outside these tests. Live integration, the other lifecycle operations,
hosting, migration and independent review are still unfinished.

Run all three suites:

```powershell
node --test authority.test.cjs keyless-integration.test.cjs remote-recovery.test.cjs
```

Crypto API reference used for this experiment:
https://nodejs.org/download/release/v24.16.0/docs/api/crypto.html

## Independent revocation checkpoint

`prepare-revocation` verifies the existing desktop/browser revocation signatures
and experimental recovery-code/browser binding signatures. It derives the revoked
entry from its current record, rejects already revoked targets, preserves other
phones, and retains recovery authorization. The same pending/finish transaction
mechanism persists the change. Retry bundle hashes now include the operation so
one operation cannot be retried under a different action.

`remote-revocation.test.cjs` adds five passing tests: proof/code refusal, target
and operation tampering, last-phone revocation across restart, preserving another
phone, and recovering after revocation without the lost phone's signature.

The fixture client now has `authorizesPhone` in addition to document-consistency
checking. A matching document alone does not authorize a revoked phone. This is
still a point-in-time fixture helper, not integrated Web Demo enforcement.

Run all suites (33 tests including the parent test):

```powershell
node --test authority.test.cjs keyless-integration.test.cjs remote-recovery.test.cjs remote-revocation.test.cjs
```

No live phone was revoked. All earlier experimental-protocol and migration
limitations still apply. Setup, additional-phone approval, initial provisioning,
Web Demo integration, independent hosting and review remain unfinished.

## Recovery setup and additional-phone checkpoint

`prepare-setup` now independently validates active-phone, browser and desktop
proofs, plus signatures binding the experimental recovery public key. It handles
first setup for an explicitly pinned fixture target and rotation for the current
recovery target. It preserves the phone list and rejects revoked phones, another
target, and reuse of the same recovery key. This remains a single designated
recovery target per authority policy, not general multi-account recovery.

`prepare-add-phone` requires both existing and new phone proofs, browser and
desktop proofs, and authority-scope/generation binding signatures. It rejects
revoked sponsors, current or historically revoked candidates, role substitution,
and self-authorization. The service constructs the appended document and preserves
all existing recovery metadata. It cannot infer that local UI confirmation occurred
from a signature alone; endpoint compromise remains outside this prototype.

Twelve lifecycle tests cover valid setup, rotation, addition, all missing proof
fields, revoked signers, existing/historical candidates, self-authorization and
recovery-key/target substitution. The complete suite now has 45 passing tests.

Run all current tests with:

```powershell
node test.cjs
```

These verifiers still require additional test-only binding signatures that the
installed mobile app does not produce. They are not live-compatible endpoints.
No repository changes, installs, deployment, recovery-code rotation or real-phone
changes were performed. Initial authenticated policy provisioning, unified recovery
format/migration, Web Demo enforcement, storage crash operations, independent
hosting and review remain outstanding. Earlier checkpoint notes are historical;
this section is the latest scope of implemented disposable verification.

## Isolated Web Demo enforcement checkpoint

`build-web-fixture.cjs` reads the actual Web Demo TypeScript source and applies
checked substitutions to produce `web-demo-fixture.ts` here, never in the live
repository. It fails if expected source locations change. The generated copy
requires explicit isolated-test mode and an injected fixture authority; it is
not a standalone launcher or deployable replacement.

Trust reads become asynchronous authority-checked reads before approval/session
authorization. Session access rechecks the live session map after the await so
concurrent logout cannot resurrect access. Redemption rechecks expiry after the
authority wait. The phone-list route checks its separately read document too.

`web-enforcement.test.cjs` runs these actual patched route handlers through real
Express/HTTP on ephemeral loopback ports, with a real HTTP authority and generated
browser/phone signatures. Only the upstream backend response and preexisting
transaction insertion are fixtures; the test does not exercise device pairing,
the iPhone app, or the complete backend start flow. Eight checks cover successful
sign-in, revocation, restored files, pending authority state, outage, logout races,
duplicate redemption and expiry during an authority wait. Full suite: 53 tests.

Revocation is observed at each authority check. A request whose check completed
before a concurrent revocation may finish afterward; this does not establish
atomic authorization spanning an arbitrary protected operation. That production
ordering requirement remains unresolved. Current denial removes a checked web
session, so an outage requires a fresh sign-in afterward. This behaviour needs
product review before live integration.

No normal Web Demo files, services, registrations or live trust were edited.
The generated copy and test-only protocol are not ready for installation. The
next work is protocol/migration review and crash-safe operational integration,
followed by independent hosting and explicit live rollout.

## iPhone protocol development checkpoint — September 26

`build-mobile-fixture.cjs` creates `mobile/recovery-setup-authority.ts` from the
existing mobile recovery setup signer using checked substitutions. It retains
the independent desktop pin, strict context validation, single-use approval,
biometric-before-private-read order, identity recheck, and decoded-secret wiping.
The additional desktop signature authenticates the authority audience, fixture
scope, generation and recovery public key. Two phone signatures are produced
inside the same biometric approval. Plaintext recovery codes never enter this
mobile request or response.

The trusted expected audience/scope is a required argument from the test harness;
it MUST NOT be learned from the scanned request. Real provisioning of that pin is
unfinished. The generated module uses test-only message types and accepts only
explicit fixture scopes; no live mobile screen imports it. It imports the existing
enrollment-authority provider when eventually placed beside that provider in an
isolated mobile build. It is not a standalone mobile app or installation package.

Five tests transpile and execute the actual generated TypeScript with real NaCl
signatures and mocked Expo SecureStore/LocalAuthentication. An independent HTTP
authority accepts the returned signatures. Tests cover tampering, wrong scope/key,
legacy-request rejection, wrong identity, biometric denial, cancellation/expiry
during biometrics and identity changes. The decoded key buffer is checked for
zeroing. No real Face ID, Keychain, Xcode build or phone installation was performed.
Transpilation checks syntax, not full app typechecking or native compilation.

The combined suite now reports 58 tests. iPhone development remains active;
replacement/add-phone mobile bindings, review UI, trusted-authority provisioning,
and an isolated device build remain to be implemented. The Mac is needed only when
ready for compilation/signing and device tests. Live app and identity are unchanged.

Expo SDK 57 references read for this work:
https://docs.expo.dev/versions/v57.0.0/
https://docs.expo.dev/versions/v57.0.0/sdk/local-authentication/

Reference used for the Node database API:
https://nodejs.org/download/release/latest-v24.x/docs/api/sqlite.html

## iPhone replacement and additional-phone checkpoint

`build-mobile-lifecycle-fixture.cjs` now generates isolated replacement and
additional-phone approval modules from the existing mobile signers. The shared
`mobile/authority-envelope.ts` checks independently supplied authority pins and
the desktop signature before approval. Replacement and both additional-phone
roles sign their authority binding during the existing biometric approval.
Additional-phone binding fields use a fixed order on both verifiers to avoid
depending on the desktop request's JSON property order.

Five additional tests execute the generated mobile code with real signatures
and mocked native APIs. They cover accepted replacement and both phone roles,
wrong identity, tampered bindings, and cancellation/concurrent approval. The
combined suite passes 63 tests. `node tools/rollback-authority/check-mobile-types.cjs`
also passes strict semantic TypeScript checking against the installed mobile
dependencies, without emitting files. This does not compile or test native iOS.

Review UI, trusted-authority provisioning, protocol/migration review and an
isolated device build remain outstanding. These modules are workspace prototypes;
no live app, trust file, registration or service was changed or deployed.

## Review interface checkpoint — September 27

`mobile/AuthorityReviewScreen.tsx` and `mobile/authority-review.ts` provide an
isolated React Native review interface for recovery setup, replacement, and both
additional-phone roles. Details come from the verified protocol review result.
The interface requires explicit confirmation, cancels pending approval on exit,
rejects repeated taps, expires waiting requests, and separates phone approval
from service confirmation. Closing while submitting cannot undo an already sent
request; failures tell the user to check the computer before starting again.

The caller must supply independently provisioned expected authority pins and a
transport implementation. No production transport or provisioning flow is
connected yet. Request changes
remount the review flow, cancelling its previous approval. No live navigation
imports this screen and no raw response JSON is displayed by it.

Strict TypeScript checking includes the TSX interface and passes. All 63 existing
protocol/integration tests still pass; these do not test rendered UI interactions.
Native rendering, accessibility/device checks and UI interaction tests remain
outstanding. Read SDK 57 documentation before this mobile change:
https://docs.expo.dev/versions/v57.0.0/

## Service confirmation checkpoint — September 27

The screen now calls `authority-completion.ts`: it generates a random 32-byte
challenge and verifies the service's signed receipt against a separately supplied
Ed25519 public-key pin. Success requires the exact audience, scope, transaction,
next generation, request hash and fresh challenge, an active state, and a recent
service timestamp. A relay cannot signal success by returning an empty result.
The `exchange` callback carries the phone response and challenge; it returns the
desktop-authenticated receipt request and the signed authority reply. The phone
checks the service signature, not the desktop request signature; the service
authenticates that request before signing its hash.

The fixture service's `receipt` action refuses pending, unrelated and initial
transactions, and ticket-only scopes. It confirms the latest active transaction
in a proof-verifying scope. A subsequent transition can make a receipt unavailable;
it is not a durable history API or proof of permanent authorization. Nor does it
prove that the desktop actually installed its file: finishing still uses the
existing desktop acknowledgment contract.

All 66 tests pass, including mobile rejection of forged/replayed/wrong-generation
receipts and service receipt checks before and after setup/addition commits.
Strict mobile TypeScript checking passes. Mobile receipt tests use a simulated
exchange; service tests use HTTP. End-to-end phone transport, authenticated pin
provisioning, native UI tests and independent hosting remain unfinished. No live
services or app installation were changed.

## Isolated HTTP relay checkpoint

`phone-relay.cjs` hosts one expiring disposable transaction on random loopback
port. `mobile/fixture-phone-transport.ts` implements the review screen's exchange
contract with an independently supplied endpoint/token, a ten-second abort,
redirect refusal and bounded request size. Native fetch behavior still needs
device validation. Response size is checked after buffering, not a streaming
memory limit; do not expose this prototype to untrusted hosting.

The relay rejects browser Origin headers, wrong Host/token/transaction, malformed
challenges and oversized requests. Identical concurrent/retried approvals share
one promise; a changed response cannot reuse that transaction. Rejected mutation
promises remain rejected and no receipt is requested. Successful retries request
a new challenge-bound receipt. This deduplication lasts only for this disposable
process: durable orchestration and restart recovery are not implemented here.

All 70 tests and strict TypeScript checking pass. Four new tests execute the
actual transpiled mobile transport against real HTTP with simulated mutation and
receipt callbacks; they do not establish a full mobile-to-authority lifecycle.
The relay is deliberately limited to 127.0.0.1, which on an iPhone refers to that
iPhone, not this computer. Physical-device connectivity, secure endpoint/pin
provisioning, a hosted HTTPS service and native UI validation are still needed.
No live files, keys or services were changed.

## Connected recovery-setup checkpoint

Four tests now execute the generated mobile recovery setup signer, actual mobile
HTTP transport, loopback relay, independent authority's HTTP/SQLite lifecycle,
and mobile receipt verifier together. The successful path confirms a real service
signature and safely repeats delivery without repeating the mutation. Failure
paths alter the phone proof, leave the authority pending, and substitute the
phone's expected service key. The last case intentionally commits at the service
but refuses phone-side success: an unverified response is not evidence that the
operation was rolled back.

The suite passes 74 tests. SecureStore and biometrics are still simulated;
browser and desktop approvals are generated by test fixtures. This connected
path covers recovery setup, not the full replacement/add-phone UI or a physical
iPhone. Desktop installation is represented by the fixture's expected bytes and
finish acknowledgment, not a production durable installation workflow. Hosted
networking and independently authenticated pin provisioning remain outstanding.

## Retired recovery-key history — September 28

Authority schema version 2 records recovery public-key fingerprints per scope.
Provisioning records the initial key where present; verified setup and replacement
reserve each successor in the same SQLite transaction as preparation. Historical
keys are never removed. An identical pending retry reuses its already verified
operation rather than attempting another reservation. Adding/revoking phones
does not rotate or reserve a new recovery key.

The suite passes 79 tests. A regression performs setup, a second code rotation,
then attempts to restore the first code with fresh valid signatures. It is refused
and current state remains active at generation 2. The history is persisted in the
database. Older fixture schemas are rejected explicitly; there is no automatic
migration that could pretend to reconstruct missing key history. Existing live
Keyless data is unaffected. Authority-database rollback protection itself remains
an operational/protocol requirement, as described in HOSTING.md.

## Durable installation journal — September 28

`durable-install.cjs` saves one immutable proof bundle and candidate document in
a local SQLite journal before contacting the authority. On resumption it reads
fresh signed authority state, prepares only from the matching original state,
installs only bytes matching the approved digest, and finishes only the matching
transaction. Already finished operations do not advance generation again.
The journal stores signatures/public verifier material, not plaintext recovery
codes. Existing saved plans cannot be overwritten through its API.

SQLite holds the cooperating installer lock across the operation, releasing it
when a process exits. Tests abruptly exit child processes after prepare, stage,
installation and authority finish, then reopen and resume successfully. A fifth
case resumes a saved but unstarted plan; another rejects mismatching candidate
bytes without installing them. Full suite: 85 passing tests.

This is isolated local orchestration, not yet connected to the phone relay.
Holding a database transaction across network calls trades concurrency for a
simple lock; competing installers may receive a busy error and must retry later.
There is no completed-plan retention/cleanup policy or multi-operation queue yet.
Power loss, hostile local filesystem races, directory-entry durability and
authority-database rollback are not covered by the process-exit tests. The
older ticket-only staged store remains solely for its existing fixtures.

## Phone relay connected to durable setup

`durable-phone-setup.cjs` joins recovery-setup phone responses to the durable
installer. It snapshots the caller's original reviewed policy and bundle, checks
the exact phone response shape/identity, verifies the complete proof bundle
before saving it, and derives candidate bytes with the same semantic verifier.
The authority independently checks its current policy. Receipts still come from
the independently signed service response and are verified by the mobile code.

All 88 tests pass. Three connected HTTP tests interrupt after preparation,
installation and finish, close/reopen the relay, and resend the same signed phone
response. Local bytes converge to the approved document and generation stays at
one, including repeated delivery. These tests use caught interruptions for the
relay; the installer tests above separately use abrupt child-process exits.

This bridge covers recovery setup only. Reopening still requires the same
original reviewed policy/bundle from the test controller, a fresh relay token,
and an unexpired request. It does not recover expired phone sessions or persist
all relay configuration. A saved installer can be resumed separately. Automatic
mobile retry/navigation, real device networking, and replacement/addition relay
bridges remain unfinished. No live app navigation imports this module.
