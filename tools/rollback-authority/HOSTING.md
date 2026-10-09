# Hosting preparation — no deployment performed

The current authority and relay are loopback fixtures. Do not expose their ports
through a tunnel or reverse proxy as a shortcut to an iPhone test.

## Proposed private-pilot topology

An independently hosted authority owns its database and signing key. Windows
retains its desktop key and local trust installation. The phone pins the public
authority key and account scope through a separately authenticated setup process.
A relay transports approvals; the authority still verifies all required proofs.
The public service must not accept arbitrary desktop backup files as bootstrap.

`service-config.cjs` validates a public candidate containing a fixture audience,
scope, HTTPS `/rpc` endpoint and Ed25519 public key. It prints two SHA-256
fingerprints: the key, and the complete canonical configuration. Comparing only
the key does not check the endpoint/account. This is syntax validation, not proof
of endpoint ownership, DNS reachability, certificate validity or trusted origin.
Nothing is persisted to phone trust and no network request is made.

## Work required before a hosted disposable test

- Select provider and DNS name; allocate persistent service storage separately
  from the laptop. Keep signing secrets out of repository, images and logs.
- Define authenticated account provisioning and pin distribution. A QR containing
  a public key cannot authenticate itself. Replacement pins must not silently
  overwrite trusted pins. Key rotation and revoked-key handling need a protocol.
- Implement a TLS-facing adapter with explicit host/origin behavior, connection
  and body limits, throttling and bounded concurrency. Existing loopback Host
  checks and clients are intentionally incompatible with public deployment.
- Implement durable relay state and staged desktop installation/resumption.
  Process-local promises are insufficient after restart. A timeout can mean
  unknown completion; it does not prove cancellation or rollback.
- Define authority backup recovery. Restoring an older authority database can
  undo its own history; separating it from laptop backups does not solve that.
  Never restore into service without independently reconciling the latest state.
- Exercise full hosted disposable workflows and native iPhone TLS/fetch behavior,
  followed by independent protocol review before migration of live identities.

The fixture protocol and experimental recovery verifier remain test-only. A
provider choice does not authorize creating a paid service or moving live trust.

## Runtime package and preflight

`build-service-package.cjs <new-absolute-directory>` copies an explicit allowlist
of 12 runtime files and writes a SHA-256 manifest. It includes only Node built-in
dependencies and three existing canonical proof helpers; it does not copy the
repository wholesale, install dependencies, or include private keys/database
files. Reusing an existing output directory is rejected. Tests load this package
outside the repository and run its preflight successfully.

Inside that package, run:

```text
node tools/rollback-authority/service-preflight.cjs <public-config.json> <private-key.pem> <authority.sqlite>
```

All three input paths must be absolute. Supply only generated disposable test
material. The checker reads the database in read-only mode, refuses a missing
database or unsupported history schema, verifies the service signing key against
the public configuration, and checks audience/scope/current document consistency.
It opens no network listener and logs no private key. It is not a full policy
audit, filesystem permissions audit, or proof of rollback resistance.

This package is a deployment building block, not a public server entry point.
The TLS-facing adapter, authenticated initial provisioning and private endpoint
access controls must be completed before any hosted test. No paid service has
been created. Full repository suite at this checkpoint: 91 passing tests.

## Startup candidate — October 9

The package now includes `provision-test-service.cjs` and `start-test-service.cjs`.
Provisioning requires a new absolute directory and HTTPS candidate endpoint. It
generates only disposable service, desktop, browser and phone identities, writes
public configuration plus private files separately, and creates a proof-verifying
fixture database. It never imports or modifies live identities. Do not upload the
`test-client-private.json` simulator file to a service host.

Startup takes an absolute JSON runtime-spec path with six absolute paths:
`configFile`, `keyFile`, `databaseFile`, `tlsKeyFile`, `tlsCertFile`, and
`accessTokenFile`. The certificate must match the configured hostname, validity
period and TLS private key. Service signing identity must match its configured
pin. Preflight accepts consistent pending transactions for restart recovery, but
still rejects inconsistent state. Runtime output contains public endpoint/state
and loopback port, not private keys or the access token.

The listener remains on 127.0.0.1 at an ephemeral port. This startup candidate is
not yet a public deployment configuration or a physical iPhone connection. The
tests run the packaged startup CLI, stop/restart it, check persisted replay
rejection, and refuse invalid startup identities. On Windows SIGTERM terminates
the child process; this does not validate Unix graceful signal behavior. Public
binding, fixed-port hosting, operator provisioning, key distribution, and a
provider-specific deployment remain outstanding.
