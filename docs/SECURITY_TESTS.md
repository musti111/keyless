# Keyless security regression checks

Keyless is a localhost prototype. These checks cover specific authentication boundaries; passing them does not establish production readiness.

## Run the isolated suite

Use Node.js 24 or later. Install the server dependencies using its lockfile if they are not already installed:

```powershell
cd server
npm ci
cd ..
node tests/security/run.cjs
```

The runner prints a result for each test group and exits nonzero if any group fails or times out. It resolves project paths relative to the repository, not a developer's home directory. To test another checkout explicitly, pass its root as the first argument.

You do not need to start the server, Web Demo, desktop agent, or mobile app. The tests do not read the real `.keyless` folders or `server/data` database. They do not generate phone approval requests or change the saved browser registration.

The suite reads the current TypeScript source. Desktop tests execute the current request handler over HTTP on an OS-assigned loopback port with in-memory filesystem fixtures. Phone approval tests invoke the current server and Web Demo route handlers with a mocked Express interface and an isolated SQLite database. Browser tests use Node WebCrypto; the cloning test checks CryptoKey structured cloning, not a real IndexedDB implementation. TypeScript stripping checks syntax, not static types. Dependency loading, middleware, browser rendering, biometric prompts, and full process startup still need integration testing.

## Coverage

| Group | Checks |
| --- | --- |
| Bootstrap expiry | Printed code does not silently rotate; exact expiry rejects; browser reports expired setup before prompting. |
| Bootstrap attempts | Five shared attempts; concurrent guesses cannot exceed the limit; status reads do not reset it; bad signatures count; valid fifth attempt succeeds; registration cannot be replaced; fresh process state permits setup. |
| Browser key creation | No private-key export during generation; private JWK/PKCS8 export fails; public JWK excludes the private scalar; original and cloned keys produce valid signatures. |
| Browser authentication | Origin-only request fails; genuine signature succeeds; identical and concurrent replays cannot obtain a second desktop signature. |
| Body tampering | All eight proof fields are tested; altered requests fail before desktop signing; unchanged controls still succeed. |
| Invalid browser credentials | Wrong client ID, random signature, and a valid signature made by an unregistered key fail. |
| Browser challenge expiry and context | One millisecond before expiry succeeds; exact expiry and later fail without signing; swapped challenge IDs, altered signed context, and disallowed HTTP Origin fail while genuine controls succeed. |
| Phone approval | Database-only approval, forged signatures, substituted database phone keys, copied approvals, expiry, and changed challenges fail; genuine approval creates one cookie; empty trust configuration refuses startup. |
| Browser session binding | Start pins the supplied public browser key and a temporary HttpOnly cookie; continuation requires that cookie. Session polling requires the cookie and a signature over the transaction, one-time nonce, origin, method, and route. Copied transaction IDs, wrong keys/cookies, cross-transaction proofs, and replay/races fail; genuine polling and completion succeed. |
| Schema migration | Approval-signature column is added to an older schema; rerunning the migration preserves existing app rows. |

The repository also contains older standalone attack scripts under component `src` directories. Those can contact running services and create test records. They are deliberately excluded from this isolated runner. The original live Origin-spoof script was previously observed returning HTTP 401 after hardening.

## Phone public-key trust configuration

Web Demo requires `.keyless/trusted-phone-keys.json` relative to its working directory. This is independent of the Keyless database and is loaded once at startup. The file is ignored by Git. Provision it before starting Web Demo; it will not be created, repaired, or updated from database/API responses automatically.

Use this structure, replacing both placeholders with an independently verified existing phone identity:

```json
{
  "version": 1,
  "credentials": [
    {
      "credentialId": "VERIFIED_PHONE_CREDENTIAL_ID",
      "publicKey": "VERIFIED_BASE64_ED25519_PUBLIC_KEY"
    }
  ]
}
```

The public key must be the canonical base64 encoding of exactly 32 Ed25519 public-key bytes. This is the phone key, not the desktop or Web Demo key. Never include a phone private key, recovery secret, or browser private key. The placeholders above are deliberately invalid until provisioned.

For the initial development installation, the owner explicitly trusted the current enrolled phone following a successful phone-approved sign-in. A new installation, restore, or replacement phone needs its own trusted enrollment confirmation. Do not treat an unverified database copy as the authority for a new pin, and do not blindly accept a changed key to make a failed login pass. A trusted operator must verify and provision any new pin out of band, then restart Web Demo. Adding a credential only to the database does not grant it access to this relying application.

Protect the trust file's integrity separately from the database and retain a trusted backup. Its public contents are not secret, but replacing them changes who can authenticate. Compromise of the Web Demo host or its trust configuration is outside the database-only protection tested here.

## Start updated services

Run each command from the matching component directory, in separate terminals:

1. `server`: `npx tsx src/index.ts` (runs the additive database migration).
2. `desktop`: `npx tsx src/web-agent.ts`.
3. `web-demo`: `npx tsx src/index.ts`.

For an update, stop the previous process in its terminal before restarting it. After the first approval-signature migration, startup reports `Added auth_sessions.approval_signature`. Existing approvals without saved signatures cannot establish a new Web Demo session; start a fresh sign-in.

During first browser registration, use the eight-digit code printed by the desktop agent within ten minutes. It permits five attempts across all callers. After lockout or expiry, restart the agent for a fresh code. A hostile local process can exhaust this setup budget and cause denial of service; this limit prevents unlimited guesses, not local-process interference.

## Live acceptance check

1. Hard-refresh Web Demo without clearing its site data or IndexedDB.
2. Sign out and sign in again using the same browser/profile. A registered browser must not ask for another setup code.
3. Confirm the expected application, computer, and origin on the phone, then approve.
4. Confirm Web Demo reaches **Signed in**.
5. For first-time registration coverage, use a separate disposable test environment. Do not delete the real browser registration or private keys to run automated checks.

Saved-key sign-in and live phone-signature verification passed during this hardening session. Repeat live acceptance after changes that affect these paths; the isolated suite does not substitute for that check.

## Remaining boundaries and checkpoint policy

Desktop private keys remain local PEM files; browser non-exportability is not a hardware-backed or XSS-resistant guarantee. Native messaging or OS-level IPC should replace the current localhost HTTP boundary in later work. Other relying applications must implement their own independent approval checks; Web Demo's pin does not automatically protect them. Database tampering can still cause denial of service and is not comprehensively prevented by this change.

Before a local checkpoint, run this suite, review the intended diff, and confirm that keys, the local trust configuration, databases, and environment files are excluded. Do not stage all untracked attack scripts without reviewing their scope. Do not push unless explicitly requested.

## Browser session binding scope

Web Demo binds the public browser key supplied at sign-in start in its own process memory; this is not a new database trust source. A temporary HttpOnly, SameSite=Strict cookie binds continuation and redemption to that browser context. Each pending poll returns a fresh signing nonce. Neither the private key nor the binding cookie is returned in JSON or logged. The nonce and transaction ID are public protocol context, not sufficient session credentials.

One sign-in attempt is supported at a time per browser profile: starting another attempt replaces the temporary cookie. After a server restart or interrupted poll, start a fresh sign-in. The existing saved browser key is retained.

The regression models an attacker who knows a pending transaction ID, including a caller that spoofs Origin. It does not establish full phishing-proxy resistance, protect a stolen authenticated session cookie, or cover host/XSS compromise. The localhost cookie is not Secure; HTTPS and a broader relay analysis remain necessary before deployment. Live acceptance of this update is still required.
