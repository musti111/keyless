# Authority-backed browser test: first integration step

The optional `KEYLESS_BROWSER_TRUST_MODE=authority` connects the existing
disposable browser experiment to the local authority's current SQLite policy.
Do not enable it on the current hosted fixture yet: its simulated phone was
revoked, and the real iPhone public key was never enrolled into that policy.
Correct behavior would be to deny it. A separately prepared disposable policy
and enrollment/recovery test are still needed before physical acceptance.

The existing default `diagnostic` mode is unchanged and is NOT account trust
enforcement. Unknown nonempty mode names refuse startup. No new mode enrolls
phones, rewrites policy, changes live accounts, or creates missing databases.
The diagnostic configured public key still selects the phone for this test;
authority mode additionally requires that key to be uniquely enrolled and not
revoked by either credential ID or public key in the current account policy.

Authority mode reads state and policy together from SQLite on every start,
challenge, approval, status and content access. It rejects missing/corrupt
policy, revision mismatch, pending state, duplicate identities, revoked keys,
unavailable authority and asynchronous/invalid provider decisions. No cached
allow decision or diagnostic fallback is used. Sessions bind the starting
scope, credential, key, generation and revision. Any subsequent difference
invalidates the session, even when that phone is still enrolled. A failed
trust check deletes the session so it cannot revive after an outage/change.

The browser continues status/content checks every three seconds after approval
and clears the displayed test result on failure. Server-side access is checked
on each request; previously delivered content cannot be recalled. All operations
are synchronous within this single-process prototype. No new public authority
RPC action exposes the policy or the internal authorization method.

Tests include real SQLite policy reads, malformed and missing enrollment,
pending/changed generations, session invalidation, failure with no fallback,
and a signed recovery-authorized revocation using the existing independent
verifier and authority protocol. The latter blocks both an approved browser
and an outstanding phone approval, including after restarting the authority.
Run `node tools/rollback-authority/test.cjs` for the full regression suite.

This remains a disposable test, not real-account rollout. Enrollment, recovery
integration, multiple-device acceptance and protection against rollback of the
authority's own disk remain separate work. No iPhone rebuild is needed for
this server-side integration: phone signatures already bind the exact server
challenge and test scope; the server binds that challenge to its trust snapshot.
