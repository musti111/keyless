# Keyless enrollment development tools

These tools are explicit local setup/rehearsal utilities, not normal Web Demo routes. Live additional-phone enrollment is not enabled. No keys, environment files, databases or trust records belong in this directory.

## Verified checkpoint

The user completed first-phone rehearsal with their real iPhone, registered Chrome key and desktop approval. Additional-phone rehearsal passed with the real iPhone authorizing a simulated new phone. Normal sign-out/sign-in subsequently reached Signed in. Two physical phones and a live additional enrollment have not been tested.

The mobile UI is under M ? Review phone setup. Add another phone uses distinct signatures for the new and existing phone. Desktop approval and browser proof are also required. Existing trust is preserved; changed trust invalidates a pending addition.

## Local rehearsals

Stop the normal Windows launcher before starting a rehearsal on port 4000. Keep Mac Expo running. Use the existing registered Chrome profile at localhost:4000.

    node tools/enrollment/rehearse-real-browser.cjs PATH_TO_KEYLESS
    node tools/enrollment/rehearse-additional-phone.cjs PATH_TO_KEYLESS EXISTING_PHONE_CREDENTIAL_ID

The second command copies public trust into a temporary directory and creates a simulated candidate. It does not enable a live authority, change live trust or add a real second phone. Follow the printed QR/code/fingerprint prompts within five minutes. Stop the rehearsal and restart the normal launcher to sign in.

## Tests

Install project mobile and desktop dependencies first, then run from the repository root:

    node tools/enrollment/test.cjs

The suite uses generated keys, simulated native APIs and temporary stores. The actual mobile signer, browser script, HTTP adapter, local approval prompt and persistence adapters are exercised. Physical test coverage is limited to the checkpoint above. Windows trust protection still relies on local filesystem permissions. Additional-phone file writers must cooperate with its lock; stale locks are not silently removed.

## First-phone enrollment for an eligible installation

Read-only check (loads public configuration only, starts no services):

    node tools/enrollment/check-live-setup.cjs PATH_TO_KEYLESS

`eligible` means the public authority and browser registration passed checks and no phone-trust file exists. It does not verify private-key availability, the phone's saved computer authority, or a complete sign-in. Any existing trust entry, including an empty, corrupt file or directory, returns `blocked-existing-trust`. Preserve existing trust; use rehearsals on an already enrolled installation.

The following experimental command is only for an eligible installation with an independently verified computer authority on the phone and an existing registered browser. Stop Web Demo first; keep the phone's development server running.

    node tools/enrollment/enroll-first-phone.cjs PATH_TO_KEYLESS --live

Open `http://localhost:4000/keyless-enrollment` in the registered browser profile and follow the phone and local terminal approval prompts. It requires a local interactive terminal, binds only loopback, expires after five minutes, and writes the first public phone pin only after all proofs and local approval pass. It never replaces an existing trust entry. Restart normal Web Demo afterward. This does not pair the computer, create a signed-in session, or provision the initial browser/computer authority.

Tests exercise live-mode HTTP and persistence with generated keys and disposable directories. Physical live first-phone enrollment remains untested. The current user's already enrolled PC is deliberately ineligible.

## Current limitations

Recovery-code setup can now be rehearsed with the trusted iPhone and registered browser. Use `rehearse-recovery-setup.cjs PATH_TO_KEYLESS TRUSTED_PHONE_CREDENTIAL` in a dedicated terminal and **M → Review phone setup → Set up recovery** on the updated phone. The rehearsal uses only a disposable trust copy; its recovery code does not recover the live account. See [phone lifecycle checkpoint](../../docs/PHONE_LIFECYCLE.md) for steps and remaining work.

The package has no live-addition command or automatic service hook. Live recovery and removal are unfinished. Recovery replacement is a tested persistence primitive, not an exposed authorization route. Phone approvals are copied manually; phone-side signed completion receipts are not implemented. Initial computer authority and registered browser provisioning remain prerequisites. This is a development prototype, not a production release.
