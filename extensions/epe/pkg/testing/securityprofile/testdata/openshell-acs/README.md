# OpenShell HTTPCallout lab for ACS Agent Sandbox

This opt-in lab preserves the request path tested with an ACS sandbox and a
dedicated reports service. For the community HTTPCallout contract use the
[loopback integration](../openshell/README.md). No production filter or
installation changes are included here.

## Which adapter to use

The tested EPE sends explicit `version: "0.1"` and `phase: "request"` fields,
workload data under `source`, rule information under `policy` and separate
`host` and `port` fields. It requires a versioned decision. A different
envelope can produce HTTP 500 when `failStrategy` is `Block`. Confirm the
actual payload before reusing this fixture.

1. [lab.cjs](lab.cjs) creates the synthetic reports service, the weekly
   sandbox and an egress TrafficPolicy. The [SecurityProfile](profile.json)
   selects HTTP requests to that service on port 8080.
2. EPE calls [front.cjs](front.cjs) over mTLS. The handler verifies the
   client, rule, request shape and short-lived sandbox binding. It accepts
   only this lab's namespace, workload, selector and origin. No original
   headers or body are requested.
3. The [Rust service](adapter/src/main.rs) listens on loopback inside the
   adapter container. It loads the pinned OpenShell Rego and
   [task policy](candidate.yaml), checks egress and evaluates the REST
   method and path. The handler returns continue without mutations or a
   local rejection. Agentio retains control of forwarding.
4. [request.cjs](request.cjs) runs the client in the sandbox and checks
   which request IDs arrived at [the origin](origin.cjs).

This setup assumes a controlled sandbox lifecycle and trusted discovery
metadata. The synthetic binding contains a Sandbox UID and a 30 minute
expiry. It does not establish an OAuth user, prove team membership, or
attest to the client executable. Traffic to the origin uses plain HTTP.
Only the provider hop in this experiment uses mTLS.

## Prepare a local copy

Work in a fresh scratch copy of this directory. Set `OPENSHELL_ROOT` to a
local OpenShell repository containing the following revision. Use the
prover built from that revision, Rust 1.95, the OpenShell build prerequisites,
Node.js, jq and a Linux amd64 toolchain. These steps do not deploy anything.

```shell
set -eu
revision=cc422a58be8d32c3909c9ac1679cb73506bd102e
mkdir core
git -C "$OPENSHELL_ROOT" archive "$revision" | tar -x -C core
cp core/crates/openshell-supervisor-network/data/sandbox-policy.rego .
echo '5b56c2c5108e6bf7d96f9e91ef2973a17e35c440643f074946e560647d4124ef  sandbox-policy.rego' | shasum -a 256 -c -
openshell-prover check candidate.yaml --boundary boundary.yaml -o json |
  jq -e '.result == "within_boundary" and .exit_code == 0'
export CARGO_TARGET_DIR="$PWD/target"
export CARGO_PROFILE_RELEASE_OPT_LEVEL=s CARGO_PROFILE_RELEASE_CODEGEN_UNITS=8
export CARGO_PROFILE_RELEASE_STRIP=symbols CARGO_PROFILE_RELEASE_PANIC=abort
cargo +1.95.0 build --manifest-path adapter/Cargo.toml --locked --release --target x86_64-unknown-linux-gnu
node - <<'JS'
const fs = require('node:fs')
const z = require('node:zlib')
const bytes = fs.readFileSync('target/x86_64-unknown-linux-gnu/release/openshell-agentio-callout')
fs.writeFileSync('callout.br', z.brotliCompressSync(bytes, {
  params: { [z.constants.BROTLI_PARAM_QUALITY]: 11 }
}))
JS
```

[deploy.cjs](deploy.cjs) checks the binary against the compressed bytes and
stages up to three immutable ConfigMap chunks in the lab. The container
verifies file digests before starting the service. Use this staging method
only for the lab. Keep image distribution and credential management under
operator control.

## Reproduce in a dedicated test cluster

The following operations create resources and can incur charges. Use an
isolated context with the ACS sandbox runtime, enhanced traffic policy,
EPE and the matching callout contract. Use a fresh namespace for each side.
Do not replace existing profiles, namespaces, provider lists or certificates.

- Export `KUBECONFIG` for the test cluster and set `cid` to the independently
  verified expected cluster ID. The scripts check `kube-system/ack-cluster-profile`.
  Create `openshell-reporter-lab` and `openshell-callout-lab`. For each new
  namespace save its metadata UID as `<namespace>.uid` in the scratch directory.
- Provision a dedicated test CA. In `openshell-callout-lab` provide the
  `openshell-rest-ca` ConfigMap with `ca.crt` and `openshell-rest-server`
  TLS Secret for `openshell-rest.openshell-callout-lab.svc.cluster.local`.
  In the EPE provider secret namespace provision `openshell-rest-epe-tls`
  with `ca.crt`, `tls.crt` and `tls.key` for a client whose certificate
  common name is `openshell-rest-epe`. Keep the signing key outside the cluster.
- Run `node lab.cjs start`. Wait for the reports Pod, sandbox and traffic
  policy to be ready. Run `node request.cjs before` as the baseline.
- Run `node deploy.cjs` and wait for the adapter Deployment and Service
  endpoints to be ready. Check that clients without the dedicated client
  certificate cannot connect. [provider.yaml](provider.yaml) shows the
  operator's named provider configuration. Register just the new entry
  through the cluster's supported configuration workflow. Applying this
  whole ConfigMap over an existing configuration can remove other settings.
- Run `node request.cjs idle` before selecting traffic. Then run
  `node lab.cjs profile`, wait for accepted references and programming,
  and run `node request.cjs first check` followed by `node request.cjs repeat check`.
  Use a unique run ID each time so origin log records remain distinct.
- Replace only `active.json` in `openshell-rest-binding` with
  `{"enabled":false}`. Wait for the projected file inside the adapter to
  update before running `node request.cjs revoked revoked`. Remove the
  lab's `weekly-only` profile, wait for propagation and run
  `node request.cjs restored restored`.

| Stage | HTTP status codes per run | Origin hits |
| --- | --- | --- |
| Before selection | 200, 200 | 2 |
| Bound task | 200, 403, 403, 403, 200 | 2 |
| Binding revoked, profile still active | 403, 403 | 0 |
| Profile removed | 200, 200, 200, 200, 200 | 5 |

The five operations are a weekly GET, monthly GET, another team's weekly
GET, weekly POST and a second weekly GET. The two-operation checks use the
first two GETs. The lab verifies provider errors separately from intentional
denials. An unavailable EPE has its own gateway failure policy.

For teardown remove selections first, confirm there are no other references,
then unregister only this provider and remove its client Secret. Delete the
lab's dedicated resources and namespaces after checking their ownership.
Keep local bindings, credentials and request logs out of version control.
