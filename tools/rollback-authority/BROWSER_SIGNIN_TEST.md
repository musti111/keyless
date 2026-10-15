# Disposable browser sign-in

This optional route demonstrates phone approval tied to one browser. It opens
only an empty disposable test account. It does not authorize the RPC endpoint,
Web Demo, or any real account, and does not read or write the trust database.
The configured phone public key is a separate test allowlist, not live enrollment
or revocation policy. Disable this experiment when finished. Do not promote it
to production account authorization.

## Enable on the existing Render service

After installing, testing and pushing the changes, rebuild the iPhone app using
the existing signing identity. Do not uninstall it. The Hosted Test screen shows
the current **public** phone key; copy that exact value to Render's environment:

* `KEYLESS_BROWSER_SIGNIN_TEST=enabled`
* `KEYLESS_BROWSER_TEST_PHONE_KEY=<public key shown on the iPhone>`

Keep existing service configuration/data and deploy the new commit. An enabled
test without a valid public key refuses startup. No additional disk, database,
private key upload or paid resource is required.

Open `https://keyless-authority-test.onrender.com/browser-test` in a computer
browser. Choose Start a test sign-in. In the iPhone Hosted Test screen, enter
the displayed 16-character code under Browser sign-in test. Approve only a
request you personally started in that browser, then approve biometrics. The
browser shows the empty disposable account after verifying its own session.

## Boundaries

* Browser cookie: fresh random 256-bit token, Secure, HttpOnly, SameSite=Strict,
  host-only, Path=/; never returned in JSON or sent to the phone. Only a hash
  of this token is included in the signed phone challenge.
* Code: random 64-bit value, two-minute pending lifetime; cannot read browser
  content or approve without the configured phone key. One challenge per request.
  If cancelled or interrupted, start a NEW request in the browser.
* Separate signature domain from the diagnostic phone proof. The phone checks
  pinned server key, endpoint, audience, scope, entered code, its public key,
  nonce and expiry before biometrics/private-key access. It verifies the signed
  receipt, wipes decoded secret bytes and detects identity changes.
* Approval challenge expires within 60 seconds. Successful browser access lasts
  at most five minutes. Logout cancels pending approval as well as access.
  Restart/redeploy discards all test sessions. Nothing is persisted.
* Same-origin JSON POSTs and cookie ownership protect browser actions. Native
  phone routes reject browser Origin headers. Responses are no-store; the page
  cannot be framed and uses no third-party scripts. No request bodies are logged.
* Globally bounded to 32 sessions and 120 API calls/minute. These are single-user
  test limits, not a production availability guarantee. No multi-user identity,
  live trust checks, recovery, or phishing-resistant enrollment is claimed.

## Verification

`node tools/rollback-authority/test.cjs` includes actual transpiled mobile signer
tests and server/HTTP guard tests: wrong phone/browser/domain, replay, forged
server proof, biometric cancellation, identity changes, expiry, logout, restart,
and capacity. Mobile API mocks do not prove native-device behavior.

Physical acceptance still required: approve on Wi-Fi and mobile data, decline
Face ID (browser must remain locked), let a code expire, verify another browser
cannot access the approved session, and sign out. Only the first browser should
receive disposable content. Disable by removing KEYLESS_BROWSER_SIGNIN_TEST and
redeploying; this also invalidates all in-memory test sessions.
