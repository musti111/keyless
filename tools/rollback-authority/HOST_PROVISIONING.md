# Preparing disposable hosted data

Run `prepare-hosted-test.cjs` locally, never as a service startup command.
It accepts a new absolute output directory and the exact assigned Render
hostname (without a scheme or path). It generates fresh simulated identities;
it does not read any live Keyless account, recovery code or phone key.

The output contains:

- `service-data`: service private key, SQLite database, public configuration,
  and access token. Transfer only this folder's contents to the persistent
  service directory over an authenticated encrypted connection.
- `client-private`: simulated client private keys, public configuration and
  access token. Keep this folder on the local test computer.
- `READY.json`: public configuration fingerprint and endpoint, written only
  after preparation and preflight succeed. No READY file means preparation
  did not complete; do not upload that output.

All files are sensitive except public configuration and READY. Do not commit,
paste into chat, or put the preparation directory in the source repository.
Restrictive POSIX modes are requested; Windows access also depends on the
parent directory's ACL. Choose a private local directory.

Deployment checklist (not yet an automated deployment):

1. Review and approve the service and persistent-disk cost, obtain the actual
   hostname, and select a disk mount path.
2. Prepare fresh disposable data locally for that exact hostname. Keep a copy
   of the public configuration fingerprint independently of the host.
3. Transfer service-data over the provider's authenticated encrypted access
   channel into a new directory on the disk. Never overwrite an existing
   authority database. Stop if any destination files already exist.
4. Compare the transferred public configuration fingerprint and run
   service-preflight against the three absolute config/key/database paths.
5. Set KEYLESS_TEST_DATA_DIR to that disk directory and use start-render-test.cjs.
   Do not initialize data in the build or startup command. Missing files must
   stop the service, not regenerate identities.
6. Test external TLS, signed requests, rejection cases and persistence across
   an actual service restart before connecting any mobile test interface.

The exact provider transfer and first-start procedure still needs validation
with the user's service. No account or billable resource is created here.
Do not restore an older disk snapshot as a recovery procedure: authority-disk
rollback resistance is not provided by this prototype.
