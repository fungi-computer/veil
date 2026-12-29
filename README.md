# Veil (`@fungi.computer/veil`)

Veil keeps passwords and API keys away from AI agents. Your host stores them,
and an agent only gets permission to perform an operation, never the secret
itself.

```mermaid
flowchart LR
  Owner[Host owner] -->|stores API keys, OAuth, model keys| Veil
  Veil --> Custody[(Sealed custody or Nango)]
  Agent[Agent] -->|asks for an operation| Veil
  Veil -->|sends with the credential| Provider[Provider]
  Provider -->|result only| Agent
```

## Quick start

Veil has no self-contained example, because every part of it needs your host:
the owner's SQLite, a `CustodyAdapter` and live authorization. Install it, then
read Set up, which names the pieces you hand to `createConnections`.

```sh
npm install @fungi.computer/veil
```

## Common tasks

### Connect a provider

See Set up and [OpenAPI door](#openapi-door).

### Use Nango for custody

See [Nango adapter](#nango-adapter).

### Let an Agent fetch the public web

See [Public-web door](#public-web-door).

### Grant a model key

See
[Model credentials and failure handling](#model-credentials-and-failure-handling).

## Reference

### Overview

Veil keeps provider credentials away from Agents. A host stores API keys, OAuth
connections and model keys behind trusted owner doors, and an Agent receives an
authorized operation, never the provider token or where it lives. It owns the
shared connections core (MCP, OpenAPI and a repository's git endpoint),
model-key grants and the Agent's anonymous public-web fetch.

## Install

```sh
npm install @fungi.computer/veil
```

## Set up

The host supplies the owner's SQLite, a `CustodyAdapter` and its live
authorization to `createConnections` (`@fungi.computer/veil/connections`).
Custody is `sealed` by default; Nango is the optional adapter
(`@fungi.computer/veil/connections/nango`). Model input cannot choose a
connection, repository or private locator. Without custody configuration, report
unavailable rather than manufacturing a connection.

Resource creation can use `grant(actor, input, "initial")`: replay reuses an
active grant but refuses an explicitly revoked one. Ordinary
`grant(actor, input)` retains the owner's explicit ability to grant access
again.

`tools(actor, connectionId)` lists MCP tool names and refreshes the owner's
stored effect snapshot. Only an explicit `readOnlyHint: true` without
`destructiveHint: true` counts as read. New and migrated connections have an
empty snapshot until listed. `effectOf(connectionId, toolName)` returns an
Effect containing `"read"` or `"write"`, using that snapshot for MCP and the
stored operation table for OpenAPI; unknown names are writes. Agent projections
include `readTools`, narrowed to the grant. These effects do not grant access.

A grant of `{ effect: "read" }` admits only those reads, on MCP as on OpenAPI;
granting one on a server never listed lists it first. A host that cannot yet put
a write in front of a person passes `agentWrites: "refused"`: no Agent writes
then, whatever its grant says, and the refusal is `read_only`.

The host runs every sign-in: its state and PKCE verifier are bound to the member
who began it, and it completes only in that member's own session. A custodian
runs none, so no returning link of another service can finish one here. GitHub
REST is an ordinary `openapi` connection with an `oauth` credential through the
App's own sign-in, one of the operator-registered providers. Each provider's
token is pinned to the origins the operator declared (`api.github.com` for
GitHub): the core refuses another at `begin` and again before every send.

A Computer's git is not a connection in this core. `github-rights.ts` is the one
place that decides a person has a repository: it signs the person in at GitHub,
asks GitHub which installations and repositories that person can open, and only
then makes a `RepositoryProof` with their rights (read or push).
`configuredComputerGitHub` pairs it with `@fungi.computer/veil/github-app`,
which has Nango's `github-app` integration (`NANGO_GITHUB_APP_INTEGRATION_ID`)
hold exactly the proven installation. That custody takes a proof and nothing
else, reads the current installation token and deletes a connection. `current`
asks GitHub again whether the same account still has the repository; the Hub
does so before a token reaches a request. The Hub places that token on a request
to `github.com` and nowhere else.

## Pasted keys in Nango

A Hub seals every pasted credential. An earlier release stored some in Nango:
`createNangoHeldKeys` reads and deletes those, and the host sends the request
itself, never through Nango's proxy.

## Nango adapter

`createNangoCustody` takes a Nango server origin, an API key and one API-key
integration for pasted credentials. These are host configuration, never browser
or model input. It holds pasted (`static`) credentials only. With
`createSharedCustody`, tokens from a sign-in stay in the host's sealed store and
a connection without a credential sends straight through. Unconfigured hosts
must report unavailable instead of substituting fake custody.

`inject` sends through Nango's proxy, which attaches the credential; the pinned
deletion endpoint returns `200 {success:true}` after deletion and
`400 {error:{code:"unknown_connection"}}` when the connection is absent. Those,
and a `404` carrying Nango's `not_found` or `unknown_connection`, settle
cleanup; nothing else does. A queued deletion whose locator a live connection
still uses is dropped unsent. A service's own refusal, a `404` included, comes
back unchanged. For a connection it cannot use, the pinned proxy answers `400`
`server_error`. A service could send the same body, so the adapter then reads
the connection from Nango: only `404` `not_found` makes it reconnect-required.
That mark does not lock a pasted credential: each later call asks again, and the
first one that works clears it. Cancellation stops the caller waiting; it does
not prove upstream work stopped or rolled back.

GitHub needs four settings of one GitHub App: `GITHUB_CLIENT_ID` and
`GITHUB_CLIENT_SECRET` for the sign-in, `GITHUB_APP_SLUG` for the page where
people install it, and `NANGO_GITHUB_APP_INTEGRATION_ID` for the Nango entry
that holds its key. Without all four a Computer's private GitHub git is off. In
that App's settings `https://<hub>/api/git/github/callback` is both one of the
callback addresses and the Setup URL, with "Redirect on update" on.

## Public-web door

`@fungi.computer/veil/public-fetch` is the one sanctioned egress for the Agent's
`web.fetch`. `configuredPublicFetch({ connect, fetch })` returns `get`, an
anonymous GET that carries no credential and only `Accept` and `User-Agent`
request headers. Each call resolves the name once (DNS-over-HTTPS through
`fetch`), refuses the whole name if any answer is not public unicast (IPv4 and
IPv6, including loopback, private, link-local, metadata, IPv4-mapped, NAT64,
6to4 and Teredo forms), and passes only those checked addresses to the host's
socket primitive (`cloudflare:sockets` `connect` in the Hub). The URL's own name
stays the `Host` header and the TLS server name, so a second lookup cannot move
the connection. `get` never follows a redirect; the caller's next hop is a new
call that resolves and checks again. The response is framed by `http-parser-js`;
compressed, layered-coded and over-long-header responses are refused.

Workerd's `startTls({ expectedServerHostname })` verifies the certificate
against that name; it reports a verification failure on the first read, which
the door types as `unavailable`.

## Keyed routes and the sanctions door

`configuredProviderEgress(env, { keyed })` also serves routes the host
registers. A `KeyedRoute` names two Worker bindings, a credential-free HTTPS
root (`urlBinding`) and a secret (`keyBinding`), plus `accepts(root)` to pin the
configured root, where the secret travels (`{ in: "query", name }` or
`{ in: "path" }`), and a Zod `body` schema for the one JSON POST shape the route
may send. Veil reads both bindings itself, so the host names them and never sees
their values. A host route may not shadow a Veil route, reuse one binding for
both, or name one of Veil's own custody bindings; construction refuses it.

Like the existing Hub search caller (`apps/hub/src/agent-web-search.ts`), a
caller obtains `baseUrl(route)` and passes credential-free requests through
`providerFetch(egress, route)`. Requests go to exactly the pinned root as single
POSTs whose JSON body the host schema accepts; caller headers, queries and
alternate paths are not forwarded. The credential-bearing URL is never returned
from `baseUrl`. Missing, invalid or unaccepted bindings refuse `unavailable`
before fetch; other destinations, methods or bodies refuse `denied`. Redirects
and non-2xx responses refuse `unavailable`; no upstream error body, headers or
URL is returned. Successful bodies are bounded to 64 MiB and refused on a
credential echo (raw, JSON-escaped or percent-encoded); request bodies are
bounded to 64 KiB. Transport failures, including aborts, expose only fixed
`VeilError` codes. Keep keys in the existing private Worker-secret custody,
never Team storage, public config, telemetry or logs. The final transport sees
the authorized URL and must not log it.

Veil also owns one anonymous door:

| Route              | Destination / allowed calls                                                                      | Private bindings                             |
| ------------------ | ------------------------------------------------------------------------------------------------ | -------------------------------------------- |
| `sanctions-screen` | GET exactly `https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.XML` | `SANCTIONS_SDN_URL` (that exact URL, opt-in) |

The sanctions GET alone may manually follow **one HTTP 302** from the exact OFAC
export to
`https://wc2h-sls-prod-public-published.s3.us-gov-west-1.amazonaws.com`, with a
path beginning `/Published/` and ending `/SDN.XML`. OFAC's signed query is
retained; caller headers/credentials and upstream cookies are not forwarded. The
Location string is capped at 8,192 code units, must have no userinfo or
fragment, and cannot change HTTPS or port 443. Veil cancels the redirect body
before the second GET, uses the original abort signal (including any caller
deadline, never restarted) and keeps the same 64 MiB download bound. Another
host/path, a missing/invalid Location, a second redirect or any other redirect
status refuses `unavailable`. Direct entry at S3 and non-GET sanctions requests
remain refused. OFAC's public list requires **no credential**, so there is no
sanctions API key binding. The caller parses the XML and decides what a match
means; this door only fetches the published list.

Provider contract source:
[OFAC data formats](https://ofac.treasury.gov/specially-designated-nationals-list-data-formats-data-schemas)
and the exact official export above. Unit fixtures prove custody and route
policy, not provisioned keys or live upstreams.

## Model credentials and failure handling

`src/model-credentials.ts` selects which key class may serve an inference
request. Personal keys do not become an App's credential; App-originated
requests use Team-authorized custody or refuse. The custodian handles provider
egress and lifecycle. An authorized Team actor can disconnect a Connection; a
failed refresh marks it reconnect-required. A late or superseded completion is
not silently activated. A canceled request stops the caller waiting, but does
not prove the provider stopped work already admitted.

No provider credential, service startup, hosted deployment or backup recovery is
established by installing or testing this adapter. Verify the configured service
and Team owner separately. The manifest declares MIT; follow the repository's
contribution instructions.

## OpenAPI door

`@fungi.computer/veil/openapi` exposes the private `createOpenApiDoor` Promise
facade. `./openapi-effect` owns the same typed Effect program. Only the Team
Connector owner calls this door, after checking current attachment revision,
selected operation and read/write effect. This is not a guest raw-request tool.

Anonymous, API-key header/query and bearer requests share the public-fetch
socket implementation: public HTTPS only, one checked DNS resolution, pinned
address with the original Host/TLS name, and no redirect following. The owner
passes the pinned base URL and the selected operation's declared header names.
The door refuses reserved headers, auth overrides and targets outside the base
path. Request and response bodies are capped at 256 KiB, the whole operation at
30 seconds, and the HTTP parser caps response headers at 64 KiB. Responses carry
only text/JSON and their media type; upstream cookies and other headers are not
returned. Non-2xx responses expose `upstream_status` and the numeric status,
without upstream error text. Common credential echoes are redacted.

`configuredOpenApiDoor` reads `OPENAPI_CREDENTIAL_MASTER_KEY` only in the
Gatekeeper. This dedicated 32-byte base64url Worker secret seals credentials
with WebCrypto AES-GCM. The host supplies an `OpenApiCredentialStore` that
persists ciphertext only, keyed by Team and Connector. Authenticated data binds
it to that owner, pinned base and auth policy. The store must honor cancellation
before a write; ciphertext stays with its private owner, never an Agent fact,
browser DTO or log. Removal is idempotent. Changing the base or auth policy
requires resealing; a copied ciphertext cannot authorize another owner or host.
The host owns durable cleanup and key provisioning/recovery; this package does
not install a secret, persist plaintext or contact a remote service during
tests. Missing custody or credentials is a typed refusal, not anonymous
fallback.

OAuth is restricted to host-configured `OpenApiOAuthProvider` ports, backed by
the existing Nango proxy. The provider fixes its base; a spec cannot choose
another destination. Nango retains OAuth custody and its own egress policy. No
generic OAuth provider or new Nango instance is introduced. An unconfigured
provider refuses `oauth_not_configured`. API-key/bearer traffic never uses
Nango.

C4's typed refusals are `denied`, `invalid_input`, `invalid_response`,
`too_large`, `timeout`, `cancelled`, `unavailable`, `credentials_missing`,
`oauth_not_configured` and `upstream_status` (with numeric `status`). Errors
never carry request URLs, credential bytes, raw response text or transport
causes.

The host supplies `networkPolicy.extraPorts` (default empty),
`deniedHostSuffixes` (exact names plus child names), and `deniedCidrs` for its
own infrastructure. No deployment addresses are hardcoded. OpenAPI permits HTTPS
on 443 unless the host explicitly adds a port. The same pinned HTTP adapter
checks policy against the URL host and **every** checked DNS answer; one denied
answer refuses the whole call. CIDR parsing and matching belong to ipaddr.js,
including mapped IPv4. The older anonymous public-web GET contract also permits
ordinary HTTP port 80; arbitrary ports require host configuration. These
policies come from trusted host configuration, never Connector data.

Custody uses `keys: { activeKeyId, keys }`, with dedicated 32-byte base64url
keys indexed by a bounded non-secret id. Envelopes carry version 1 and key id;
the key id is authenticated along with Team, Connector, base and auth policy. On
rotation, retain old keys for reads while all new seals use the active key.
Retire an old key only once its remaining records have been resealed or removed.
`configuredOpenApiDoor` uses `OPENAPI_CREDENTIAL_KEY_ID` (default `primary`) for
`OPENAPI_CREDENTIAL_MASTER_KEY`, plus host-supplied `previousCredentialKeys`.
Key material never leaves this private custody port. Unknown key ids and
copied/substituted ids refuse; there is no old-envelope shim.

Responses redact raw, JSON-escaped, percent-encoded, base64 and base64url
credential echoes before returning a body. Response headers remain limited to
the media type, with sensitive media types refused; upstream errors still carry
only the numeric status. OAuth ports now receive `teamId` as well as the private
locator; the adapter must verify that the connection belongs to that Team. C7
must obtain the locator exclusively from the Team-owned Connector record and
collapse connect-unavailable/timeout into one Agent-facing code.

## Vault and existing custody

Veil's existing `credential-store` and Connections core are the custody
foundation for the
[accepted Vault decision](../../wiki/3-resources/decisions/adr-vault-v1.md).
Today `createSealedCustody` places a Connection credential inside the store's
`withSecret` callback at final send; the host supplies live authorization. This
is not a generic secret-read API for Agents.

The Vault decision is not an implemented package API or a release claim. This
README does not establish an HTTP-secret surface, `secret.use`, envelope keys, a
usage audit, a Vault page or general Session/log redaction. Existing OpenAPI
echo checks above qualify only that door. The Wiki decision owns the extension
and its limits; source and consumer tests establish which behavior is actually
available.

## Examples

There is no standalone example. [Set up](#set-up) is the closest thing, and the
tests in this package exercise each door.

## Contribute

Run `pnpm --filter @fungi.computer/veil test` for the package's synthetic
custody, signed-webhook and public-fetch checks. A unit test does not prove a
live Nango service or provider account.

`test/fixtures/connections-caller-laws.ts` runs one Connections caller against
both deterministic external custody
(`test/connections-caller-conformance.test.ts`) and the pinned native Nango
server (`test/connections-caller.native.mjs`). Run the native proof from the
repository root with
`node_modules/.bin/tsx packages/veil/test/connections-caller.native.mjs` inside
the host's heavy-command slot. It needs Docker, the existing `docker0` bridge,
OpenSSL and the pinned image; it creates and removes its own PostgreSQL, Nango,
TLS provider and SQLite stores. Set `TMPDIR` to an ignored worktree-local
`.botanical/` directory for its temporary files.

The shared sequence proves a synthetic repository metadata read, durable reopen,
current grantor/Agent/operation authority, pre-dispatch cancellation, provider
failure, custodian outage and disconnect with repairable cleanup. Losing the
acknowledgement after an actual deletion must leave cleanup pending; reopening
and retrying receives native absence and clears it without restoring access.
Only the external custodian differs between runs. The native TLS certificate is
trusted only inside its disposable container. This is static-credential caller
equivalence, not a live GitHub OAuth ceremony, Hub browser/Session proof or
production recovery qualification. Suite D separately owns backup/key restore;
`test/nango-local-custody-suite-d.mjs` is its command entrypoint.

See [`LICENSE`](LICENSE).

## AI Gateway log privacy

Provider egress sends `cf-aig-collect-log-payload: false` on gateway requests,
replacing any caller value. Native Workers AI hosts use `aiGatewayHeaders` from
`@fungi.computer/veil/ai-gateway-privacy` for the binding's top-level
`extraHeaders` dictionary. Metadata remains available for usage and cost
reconciliation. This policy does not control Logpush exports or erase previously
stored logs.
