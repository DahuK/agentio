# Exercise OpenShell through HTTPCallout

A weekly reporter can read one report from `api.example.com`. A monthly
report and a write use the same destination. This opt-in test checks that
the existing AgentIO callout can enforce this distinction and preserve a
later native block. No installation, CRD, production filter or default
changes are required.

## Run the tests

Run from the AgentIO repository root. The first command checks selection
and provider failures without any external application.

```sh
pkg=./extensions/epe/pkg/testing/securityprofile
go test -count=1 -run '^TestOpenShellCalloutCompatibility$' "$pkg"
```

For the full test, use a local checkout of
[OpenShell](https://github.com/ai-openshell/openshell/tree/cc422a58be8d32c3909c9ac1679cb73506bd102e)
containing the pinned Git object. Install Go, OpenShell's Rust build
prerequisites, Bash, OpenSSL with `-addext` and Podman. On macOS start
Podman Machine first. Native Linux uses host networking with a loopback
listener. Run in an isolated development environment.

```sh
bash "$pkg/testdata/openshell/verify.sh" /path/to/openshell
```

The script stages a clean archive and seeds Cargo resolution from the
upstream lockfile in a private temporary directory. It starts a loopback
adapter on a random port. The default Envoy image comes from
`docker/Dockerfile.gateway`. Set `ENVOY_IMAGE` to a matching local image
ID for an offline run. The script leaves the checkouts alone. Go, Cargo
and Podman may populate their normal caches.

## What a pass means

The client connects to Envoy over TLS. Envoy sends request headers and
trusted fixture attributes to AgentIO's real gRPC external processor.
[The selected rule](profile.yaml) invokes the local Rust adapter through
the HTTPCallout provider registry. The adapter runs the pinned OpenShell
network and REST evaluators. An allowed request still passes through
later AgentIO rules before Envoy connects to the controlled TLS origin.
The test verifies the certificate on both hops and compares HTTP status,
callout count and origin hits per request.

| Case | HTTP | Callouts | Origin hits |
| --- | --- | --- | --- |
| No profile, unselected, unselected during provider failure | 200 | 0 | 1 each |
| Weekly GET, repeat after denial, repeat after recovery | 200 | 1 each | 1 each |
| Monthly GET, other team, POST, query string | 403 | 1 each | 0 |
| Matched provider unavailable | 500 | 1 | 0 |
| Continue followed by [native block](native.yaml) | 451 | 1 | 0 |
| External processor unavailable with failure mode closed | 500 | 0 | 0 |

The profile tests additionally exercise cleartext and unknown, missing
or differently bound sandbox identities. A provider failure is scoped
to selected traffic. A failed external processor affects all traffic
using this Envoy listener's fail-closed setting.

## Scope

The test uses an in-memory profile store and injects fixed filter state
in Envoy. It exercises neither Kubernetes discovery nor OAuth, HBONE
identity propagation or a deployed gateway. No real credentials are used.
The trusted fixtures map a namespace and sandbox UID to a policy. A
request header cannot select a team. The rule requests no extra headers
or body. The demo rejects queries and noncanonical paths. It supports
only these reviewed, sandbox-wide REST fixtures.

Keep this adapter on loopback. A deployment would require authenticated
transport, trusted and revocable task bindings, a configured provider,
visibility into the operation and a tested policy for provider failures.
Install the provider before selecting any workloads. Remove selection
before taking down the provider. Do not apply these test profiles to a
shared cluster.
