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

## Current limitations

The package has no live-addition command or automatic service hook. It excludes the experimental first-phone live command. Recovery and removal are separate work. Phone approvals are copied manually; phone-side signed completion receipts are not implemented. Initial computer authority and registered browser provisioning remain prerequisites. This is a development prototype, not a production release.
