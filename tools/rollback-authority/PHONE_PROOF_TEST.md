# Hosted diagnostic phone proof

Disabled by default. Set `KEYLESS_PHONE_PROOF_TEST=enabled` on the existing
disposable Render service and deploy this revision to enable it.

The mobile screen offers a separate, explicitly labeled signature test.
It sends a public phone key and fresh client nonce to `/phone-proof/challenge`,
checks the service signature against the compiled public pin, then requests
strong biometrics with device-passcode fallback disabled. Only after approval
does it read the existing private key, sign a diagnostic-only challenge and
send the signature to `/phone-proof/approve`. Decoded secret bytes are wiped.
Closing the screen cancels further client work; a request already received by
the server may still complete. No trust or account mutation occurs.

The server verifies possession of the supplied public key, not membership of
an enrolled account. It returns a signed receipt bound to the exact challenge,
client nonce, scope and public key. The phone verifies that receipt before
showing success. This is NOT a login, enrollment, recovery or authorization
endpoint. It does not consult or update the authority trust database.

The public pins target Mustafa's independently verified disposable deployment
only. Never put the service bearer token or simulator private keys in the app.
Public key disclosure to the test service occurs only on an explicit tap.

Challenges expire after 60 seconds, are single-use and are held in memory
(maximum 32). Restart discards them. The route has a global 60-request/minute
budget, HTTPS forwarding/Host checks, no browser Origin access, and bounded
JSON bodies. These prototype limits are not multi-user production controls.
The endpoint does not log request bodies, keys or signatures.

Verification: run `node tools/rollback-authority/test.cjs`. Phone proof tests
run transpiled mobile crypto with simulated SecureStore and biometrics.
A physical iPhone still must test successful approval, biometric cancellation,
and server unavailability. Native fetch behavior is not proven by these tests.

Remove KEYLESS_PHONE_PROOF_TEST (or set it to disabled) and redeploy when the
diagnostic is no longer needed. Existing RPC behavior remains separate.
