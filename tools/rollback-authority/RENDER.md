# Render adapter: disposable test only

This adapter is preparation, not a deployment. No hosted service is created by
these files. The iPhone app does not use this endpoint yet.

Render terminates public HTTPS and forwards HTTP to the process. Start with:

```
node tools/rollback-authority/start-render-test.cjs
```

Use Node 24 with built-in SQLite support. Render supplies `PORT`, `RENDER=true`
and `RENDER_EXTERNAL_HOSTNAME`. Set `KEYLESS_HOSTED_TEST=disposable-only` and
`KEYLESS_TEST_DATA_DIR` to an absolute directory on an attached persistent disk.
The process binds to `0.0.0.0`. Do not expose this HTTP listener directly outside
Render's TLS ingress. Only default `*.onrender.com` hostnames are supported.

The persistent directory must already contain `public-config.json`,
`service-key.pem`, `authority.sqlite` and `access-token.txt` from disposable
provisioning. The public configuration endpoint must equal
`https://<RENDER_EXTERNAL_HOSTNAME>/rpc`. Missing or mismatched files stop startup;
startup never creates a replacement database or changes trusted keys. Keep the
simulator's `test-client-private.json` off the hosted service.

`GET /healthz` is public process liveness only. It does not check database health.
`POST /rpc` requires the private bearer token, correct Host, HTTPS forwarding
header, no browser Origin, and a valid signed authority request. Forwarding
headers are not authentication. Requests and bodies are bounded; the global
rate limit is intended for a small private test, not public multi-user traffic.

Before deployment we still need to choose/approve the paid service and disk,
prepare a secure first-time provisioning/transfer procedure, and verify real
ingress headers, restart persistence and TLS from an external client. Unit tests
use mock streams; they do not establish that Render networking works. The
current disk/database design does not prevent restoring an old authority disk
snapshot. Do not connect live trust or recovery data.

Provider references:
- https://render.com/docs/web-services
- https://render.com/docs/disks

Only disk-mounted paths persist. A free ephemeral filesystem is unsuitable for
the authority's trust history. Review current pricing before creating resources.
