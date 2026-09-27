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
