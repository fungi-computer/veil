# @fungi.computer/veil

## 0.18.14

### Patch Changes

- @fungi.computer/forage@0.10.16
  - @fungi.computer/mycelium@0.6.60

## 0.18.13

### Patch Changes

- @fungi.computer/forage@0.10.15
  - @fungi.computer/mycelium@0.6.59

## 0.18.12

### Patch Changes

- Updated dependencies
  - @fungi.computer/cairn@0.1.4
  - @fungi.computer/mycelium@0.6.58
  - @fungi.computer/forage@0.10.14

## 0.18.11

### Patch Changes

- Updated dependencies
  - @fungi.computer/mycelium@0.6.57

## 0.18.10

### Patch Changes

- @fungi.computer/forage@0.10.13
  - @fungi.computer/mycelium@0.6.56

## 0.18.9

### Patch Changes

- @fungi.computer/forage@0.10.12
  - @fungi.computer/mycelium@0.6.55

## 0.18.8

### Patch Changes

- @fungi.computer/mycelium@0.6.54
  - @fungi.computer/forage@0.10.11

## 0.18.7

### Patch Changes

- Changes since 0.18.6:

  - fix(veil): preserve cancellation after outgoing Request collection

## 0.18.6

### Patch Changes

- @fungi.computer/forage@0.10.10
  - @fungi.computer/mycelium@0.6.53

## 0.18.5

### Patch Changes

- Updated dependencies
  - @fungi.computer/mycelium@0.6.52

## 0.18.4

### Patch Changes

- @fungi.computer/forage@0.10.9
  - @fungi.computer/mycelium@0.6.51

## 0.18.3

### Patch Changes

- @fungi.computer/forage@0.10.8
  - @fungi.computer/mycelium@0.6.50

## 0.18.2

### Patch Changes

- @fungi.computer/mycelium@0.6.49

## 0.18.1

### Patch Changes

- @fungi.computer/mycelium@0.6.48

## 0.18.0

### Minor Changes

- Changes since 0.17.5:

  - fix(veil): never delete a key a live connection still uses
  - fix(connections): keep saved tokens in while off, and close three gaps
  - fix(connections): keep the uncertain-write warning and finish deleting
    secrets
  - fix(connections): seal pasted keys again, and alert when a secret will not
    delete
  - fix(connections): close the security review's gaps before Agents use them
  - feat(hub): let agents only read through a team's connections

### Patch Changes

- @fungi.computer/forage@0.10.7
  - @fungi.computer/mycelium@0.6.47

## 0.17.5

### Patch Changes

- @fungi.computer/forage@0.10.6
  - @fungi.computer/mycelium@0.6.46

## 0.17.4

### Patch Changes

- @fungi.computer/forage@0.10.5
  - @fungi.computer/mycelium@0.6.45

## 0.17.3

### Patch Changes

- @fungi.computer/forage@0.10.4
  - @fungi.computer/mycelium@0.6.44

## 0.17.2

### Patch Changes

- @fungi.computer/forage@0.10.3
  - @fungi.computer/mycelium@0.6.43

## 0.17.1

### Patch Changes

- @fungi.computer/forage@0.10.2
  - @fungi.computer/mycelium@0.6.42

## 0.17.0

### Minor Changes

- Changes since 0.16.1:

  - fix(darkroom): send flux 2 pictures through the gateway as a form
  - feat(hub): send the REST-only models through Cloudflare's REST API

### Patch Changes

- @fungi.computer/forage@0.10.1
  - @fungi.computer/mycelium@0.6.41

## 0.16.1

### Patch Changes

- Changes since 0.16.0:

  - fix(veil): hand back every refusal of a service whole
  - fix(connections): keep a connection when the service answers 404

## 0.16.0

### Minor Changes

- Changes since 0.15.3:

  - fix(hub): stop waiting on a silent service and say which one
  - perf(veil): load the secret pattern engine with its rules
  - feat(hub): end an agent's account access with the admin who allowed it
  - fix(veil): refuse an oversized upload instead of waiting on it
  - fix(hub): choose a connected key's model from its whole list
  - feat(hub): connect a model from the chat and go on with the message
  - fix(veil): keep api connections off the raw door and move a repeated grant
  - feat(deploy): let the tunnel and the key for own domains be switched on
  - feat(sites): pay for an own domain from credit, a month at a time

### Patch Changes

- Updated dependencies
- Updated dependencies
- Updated dependencies
  - @fungi.computer/cairn@0.1.3
  - @fungi.computer/forage@0.10.0
  - @fungi.computer/mycelium@0.6.40

## 0.15.3

### Patch Changes

- Changes since 0.15.2:

  - fix(veil): match a wrapped address against our own servers
  - fix(deps): update undici, the MCP server, Wrangler, semver and smol-toml

- Updated dependencies
  - @fungi.computer/mycelium@0.6.39
  - @fungi.computer/forage@0.9.1

## 0.15.2

### Patch Changes

- Changes since 0.15.1:

  - fix(holdings): alert and retry hourly when the sanctions list does not load
  - fix(holdings): name ourselves when loading the sanctions list

- Updated dependencies
- Updated dependencies
  - @fungi.computer/forage@0.9.0
  - @fungi.computer/mycelium@0.6.38

## 0.15.1

### Patch Changes

- Updated dependencies
  - @fungi.computer/mycelium@0.6.37

## 0.15.0

### Minor Changes

- Changes since 0.14.17:

  - fix(agents): keep the right GitHub connection when two sign-ins finish
    together
  - fix(connections)!: let the Hub run every sign-in, and keep Nango as storage
  - fix(connections): connect a GitHub repository only for someone GitHub says
    can open it

### Patch Changes

- @fungi.computer/forage@0.8.30
  - @fungi.computer/mycelium@0.6.36

## 0.14.17

### Patch Changes

- Changes since 0.14.16:

  - fix(veil): preserve uncertainty after interrupted writes
  - fix(veil): preserve uncertain connection write outcomes
  - fix(veil): keep proxy failures distinct from service refusals

- Updated dependencies
  - @fungi.computer/mycelium@0.6.35
  - @fungi.computer/forage@0.8.29

## 0.14.16

### Patch Changes

- Changes since 0.14.15:

  - fix(hub): send a call on a Team's own key again only when it cost nothing
  - fix: keep ai payloads out of gateway logs
  - fix(hub): require the gateway for paid media and search

- @fungi.computer/mycelium@0.6.34

## 0.14.15

### Patch Changes

- Updated dependencies
  - @fungi.computer/mycelium@0.6.33
  - @fungi.computer/forage@0.8.28

## 0.14.14

### Patch Changes

- @fungi.computer/mycelium@0.6.32
  - @fungi.computer/forage@0.8.27

## 0.14.13

### Patch Changes

- @fungi.computer/forage@0.8.26
  - @fungi.computer/mycelium@0.6.31

## 0.14.12

### Patch Changes

- Republish current source after an earlier publication advanced npm beyond the
  source version.
- Updated dependencies
  - @fungi.computer/forage@0.8.25
  - @fungi.computer/mycelium@0.6.30

## 0.14.10

### Patch Changes

- @fungi.computer/forage@0.8.23
  - @fungi.computer/mycelium@0.6.28

## 0.14.9

### Patch Changes

- Changes since 0.14.8:

  - fix(tooling): pack each package once for every stranger proof

- Updated dependencies
- Updated dependencies
- Updated dependencies
  - @fungi.computer/cairn@0.1.2
  - @fungi.computer/forage@0.8.22
  - @fungi.computer/mycelium@0.6.27

## 0.14.8

### Patch Changes

- @fungi.computer/forage@0.8.21
  - @fungi.computer/mycelium@0.6.26

## 0.14.7

### Patch Changes

- @fungi.computer/forage@0.8.20
  - @fungi.computer/mycelium@0.6.25

## 0.14.6

### Patch Changes

- @fungi.computer/mycelium@0.6.24

## 0.14.5

### Patch Changes

- @fungi.computer/forage@0.8.19
  - @fungi.computer/mycelium@0.6.23

## 0.14.4

### Patch Changes

- @fungi.computer/forage@0.8.18
  - @fungi.computer/mycelium@0.6.22

## 0.14.3

### Patch Changes

- @fungi.computer/forage@0.8.17
  - @fungi.computer/mycelium@0.6.21

## 0.14.2

### Patch Changes

- @fungi.computer/forage@0.8.16
  - @fungi.computer/mycelium@0.6.20

## 0.14.1

### Patch Changes

- @fungi.computer/mycelium@0.6.19

## 0.14.0

### Minor Changes

- Changes since 0.13.7:

  - fix(repository): mark stranger required for braid, computer and veil
  - feat(repository): prove the seven remaining public packages with the
    stranger pack check
  - fix(repository): hash the process group helper for six test tasks and brace
    helper test arrows
  - fix(packages): list the packed files that drifted from the stranger
    inventories
  - fix(repository): signal process groups in packages and apps only through
    guarded helpers

### Patch Changes

- @fungi.computer/mycelium@0.6.18
  - @fungi.computer/forage@0.8.15

## 0.13.7

### Patch Changes

- @fungi.computer/mycelium@0.6.17

## 0.13.6

### Patch Changes

- @fungi.computer/forage@0.8.14
  - @fungi.computer/mycelium@0.6.16

## 0.13.5

### Patch Changes

- @fungi.computer/mycelium@0.6.15
  - @fungi.computer/forage@0.8.13

## 0.13.4

### Patch Changes

- @fungi.computer/mycelium@0.6.14

## 0.13.3

### Patch Changes

- Changes since 0.13.2:

  - fix(veil): budget sqlite capacity tests for shared ci

- @fungi.computer/forage@0.8.12
  - @fungi.computer/mycelium@0.6.13

## 0.13.2

### Patch Changes

- Changes since 0.13.1:

  - fix(veil): compact expired audit histories (wip)

- @fungi.computer/forage@0.8.11
  - @fungi.computer/mycelium@0.6.12

## 0.13.1

### Patch Changes

- @fungi.computer/forage@0.8.10
  - @fungi.computer/mycelium@0.6.11

## 0.13.0

### Minor Changes

- Changes since 0.12.14:

  - fix(veil): bind owner edits through awaited import
  - perf(veil): load owner edits on first use
  - feat(veil): retain owner-listed connection tool effects

### Patch Changes

- @fungi.computer/forage@0.8.9
  - @fungi.computer/mycelium@0.6.10

## 0.12.14

### Patch Changes

- @fungi.computer/forage@0.8.8
  - @fungi.computer/mycelium@0.6.9

## 0.12.13

### Patch Changes

- @fungi.computer/forage@0.8.7
  - @fungi.computer/mycelium@0.6.8

## 0.12.12

### Patch Changes

- @fungi.computer/forage@0.8.6
  - @fungi.computer/mycelium@0.6.7

## 0.12.11

### Patch Changes

- Updated dependencies
  - @fungi.computer/mycelium@0.6.6

## 0.12.10

### Patch Changes

- @fungi.computer/forage@0.8.5
  - @fungi.computer/mycelium@0.6.5

## 0.12.9

### Patch Changes

- @fungi.computer/mycelium@0.6.4

## 0.12.8

### Patch Changes

- @fungi.computer/forage@0.8.4
  - @fungi.computer/mycelium@0.6.3

## 0.12.7

### Patch Changes

- @fungi.computer/mycelium@0.6.2

## 0.12.6

### Patch Changes

- @fungi.computer/forage@0.8.3
  - @fungi.computer/mycelium@0.6.1

## 0.12.5

### Patch Changes

- Updated dependencies
  - @fungi.computer/mycelium@0.6.0
  - @fungi.computer/forage@0.8.2

## 0.12.4

### Patch Changes

- @fungi.computer/forage@0.8.1
  - @fungi.computer/mycelium@0.5.18

## 0.12.3

### Patch Changes

- Updated dependencies
  - @fungi.computer/forage@0.8.0
  - @fungi.computer/mycelium@0.5.17

## 0.12.2

### Patch Changes

- @fungi.computer/forage@0.7.2
  - @fungi.computer/mycelium@0.5.16

## 0.12.1

### Patch Changes

- Updated dependencies
  - @fungi.computer/forage@0.7.1
  - @fungi.computer/mycelium@0.5.15

## 0.12.0

### Minor Changes

- Changes since 0.11.26:

  - feat(computer): initialize environment files and setup on creation

## 0.11.26

### Patch Changes

- Updated dependencies
  - @fungi.computer/forage@0.7.0
  - @fungi.computer/mycelium@0.5.14

## 0.11.25

### Patch Changes

- @fungi.computer/forage@0.6.7
  - @fungi.computer/mycelium@0.5.13

## 0.11.24

### Patch Changes

- @fungi.computer/forage@0.6.6
  - @fungi.computer/mycelium@0.5.12

## 0.11.23

### Patch Changes

- @fungi.computer/forage@0.6.5
  - @fungi.computer/mycelium@0.5.11

## 0.11.22

### Patch Changes

- @fungi.computer/forage@0.6.4
  - @fungi.computer/mycelium@0.5.10

## 0.11.21

### Patch Changes

- @fungi.computer/forage@0.6.3
  - @fungi.computer/mycelium@0.5.9

## 0.11.20

### Patch Changes

- @fungi.computer/forage@0.6.2
  - @fungi.computer/mycelium@0.5.8

## 0.11.19

### Patch Changes

- Updated dependencies
  - @fungi.computer/mycelium@0.5.7

## 0.11.18

### Patch Changes

- @fungi.computer/forage@0.6.1
  - @fungi.computer/mycelium@0.5.6

## 0.11.17

### Patch Changes

- Updated dependencies
  - @fungi.computer/forage@0.6.0
  - @fungi.computer/mycelium@0.5.5

## 0.11.16

### Patch Changes

- Updated dependencies
  - @fungi.computer/mycelium@0.5.4

## 0.11.15

### Patch Changes

- Updated dependencies
  - @fungi.computer/mycelium@0.5.3

## 0.11.14

### Patch Changes

- @fungi.computer/forage@0.5.5
  - @fungi.computer/mycelium@0.5.2

## 0.11.13

### Patch Changes

- Updated dependencies
- Updated dependencies
  - @fungi.computer/cairn@0.1.1
  - @fungi.computer/mycelium@0.5.1
  - @fungi.computer/forage@0.5.4

## 0.11.12

### Patch Changes

- Updated dependencies
  - @fungi.computer/mycelium@0.5.0

## 0.11.11

### Patch Changes

- @fungi.computer/mycelium@0.4.14

## 0.11.10

### Patch Changes

- @fungi.computer/forage@0.5.3
  - @fungi.computer/mycelium@0.4.13

## 0.11.9

### Patch Changes

- Updated dependencies
  - @fungi.computer/forage@0.5.2
  - @fungi.computer/mycelium@0.4.12

## 0.11.8

### Patch Changes

- @fungi.computer/forage@0.5.1
  - @fungi.computer/mycelium@0.4.11

## 0.11.7

### Patch Changes

- Updated dependencies
  - @fungi.computer/forage@0.5.0
  - @fungi.computer/mycelium@0.4.10

## 0.11.6

### Patch Changes

- @fungi.computer/forage@0.4.1
  - @fungi.computer/mycelium@0.4.9

## 0.11.5

### Patch Changes

- Changes since 0.11.4:

  - fix(veil): hold back only text that could begin a stored value

## 0.11.4

### Patch Changes

- Updated dependencies
  - @fungi.computer/forage@0.4.0
  - @fungi.computer/mycelium@0.4.8

## 0.11.3

### Patch Changes

- Changes since 0.11.2:

  - fix(veil): treat an edited record key id as tampering
  - fix(veil): tell an unknown key id apart from a corrupt envelope
  - fix(veil): retry the rule table after a failed parse

## 0.11.2

### Patch Changes

- Changes since 0.11.1:

  - fix(oyster): note an unclosed private key at the end of the build log

## 0.11.1

### Patch Changes

- Changes since 0.11.0:

  - fix(veil): give the workerd Connection packages a test:unit tier
  - fix(veil): run the workerd Connection proofs in the merge gate
  - fix(veil): send OAuth Connection requests with a manual redirect

## 0.11.0

### Minor Changes

- Changes since 0.10.2:

  - feat(truffle): provide the claude subscription sign-in only through an
    extension

## 0.10.2

### Patch Changes

- Changes since 0.10.1:

  - fix(oyster): mask a held private key through its end line after the ceiling
  - fix(oyster): hold an unfinished private key or curl command in the build log

## 0.10.1

### Patch Changes

- Changes since 0.10.0:

  - fix(oyster): keep build log redaction linear when secrets are frequent

## 0.10.0

### Minor Changes

- Changes since 0.9.0:

  - feat(veil): scope an HTTP secret's destinations by update and audit every
    Connection use

## 0.9.0

### Minor Changes

- Changes since 0.8.2:

  - fix(veil): strip routing headers before a Connection places a value
  - fix(veil): send Connection requests with a manual redirect so Workers accept
    them
  - feat(computer): place Vault keys from Hub and Oyster gateways for Agent
    commands
  - feat(veil): mask a bound host's echo of a placed secret and audit it

## 0.8.2

### Patch Changes

- Changes since 0.8.1:

  - fix(veil): mark gitleaks rule patterns that match themselves
  - fix(veil): commit the gitleaks rule table so captured Apps build

## 0.8.1

### Patch Changes

- Changes since 0.8.0:

  - fix(veil): load the gitleaks rule table on first pattern scan

- @fungi.computer/mycelium@0.4.7

## 0.8.0

### Minor Changes

- Changes since 0.7.9:

  - fix(veil): redact secrets embedded mid-base64 and JSON \u escapes
  - fix(veil): recheck every secret subject and protect post-send refusals
  - fix(veil): retry a failed envelope migration without dropping its promise
  - feat(veil): give Session hosts a fingerprint redactor, not values
  - fix(veil): follow the Vault ADR audit and subject rules
  - feat(veil): retain previous Hub credential keys for envelope rotation
  - fix(hub): name the secret.use key grant and keep shared secret laws on the
    public contract
  - feat(veil): keep secrets as http connections with subject grants and audit
  - feat(veil): seal credentials under owner envelope keys with configured
    rotation
  - feat(veil): add known-value and gitleaks default-rule redaction

### Patch Changes

- @fungi.computer/mycelium@0.4.6
  - @fungi.computer/forage@0.3.13

## 0.7.9

### Patch Changes

- @fungi.computer/mycelium@0.4.5

## 0.7.8

### Patch Changes

- @fungi.computer/forage@0.3.12
  - @fungi.computer/mycelium@0.4.4

## 0.7.7

### Patch Changes

- @fungi.computer/forage@0.3.11
  - @fungi.computer/mycelium@0.4.3

## 0.7.6

### Patch Changes

- @fungi.computer/mycelium@0.4.2

## 0.7.5

### Patch Changes

- Changes since 0.7.4:

  - fix(hub): recheck management authority before custody completion

- @fungi.computer/mycelium@0.4.1
  - @fungi.computer/forage@0.3.10

## 0.7.4

### Patch Changes

- Updated dependencies
  - @fungi.computer/mycelium@0.4.0
  - @fungi.computer/forage@0.3.9

## 0.7.3

### Patch Changes

- @fungi.computer/forage@0.3.8
  - @fungi.computer/mycelium@0.3.11

## 0.7.2

### Patch Changes

- @fungi.computer/forage@0.3.7
  - @fungi.computer/mycelium@0.3.10

## 0.7.1

### Patch Changes

- @fungi.computer/forage@0.3.6
  - @fungi.computer/mycelium@0.3.9

## 0.7.0

### Minor Changes

- Changes since 0.6.6:

  - feat(model-keys): connect every API-key provider Pi ships from one list

## 0.6.6

### Patch Changes

- Changes since 0.6.5:

  - fix(oyster): connect Cloudflare model keys from Settings

## 0.6.5

### Patch Changes

- @fungi.computer/forage@0.3.5
  - @fungi.computer/mycelium@0.3.8

## 0.6.4

### Patch Changes

- Updated dependencies
  - @fungi.computer/mycelium@0.3.7
  - @fungi.computer/forage@0.3.4

## 0.6.3

### Patch Changes

- Updated dependencies
  - @fungi.computer/mycelium@0.3.6
  - @fungi.computer/forage@0.3.3

## 0.6.2

### Patch Changes

- Changes since 0.6.1:

  - fix(veil): keep exhausted credential cleanup pending
  - fix(oyster): qualify the packed dependency inventory for strangers

- Updated dependencies
  - @fungi.computer/mycelium@0.3.5
  - @fungi.computer/forage@0.3.2

## 0.6.1

### Patch Changes

- Changes since 0.6.0:

  - fix(oyster): complete runtime dependency qualification closure

## 0.6.0

### Minor Changes

- Changes since 0.5.0:

  - feat(connections): move GitHub and Computer Git onto the shared connections
    core
  - fix(connections): pin each OAuth provider's credential to its declared API
    origins
  - feat(connections): move GitHub and Computer Git onto the shared connections
    core

## 0.5.0

### Minor Changes

- Changes since 0.4.0:

  - fix(connections): keep the provider type free of SDK declarations and order
    webhook checks
  - fix(connections): satisfy the lint, type and suppression gates
  - feat(connections): let Nango hold credentials and run sign-ins as optional
    custody
  - feat(connections): sign in to MCP and REST connections on the hub
  - feat(connections): bring MCP connections and the one connections port to the
    hub
  - feat(connections): one connections panel and port on the standalone host
  - perf(veil): keep the MCP client and Forage out of the Team's eager graph
  - fix(veil): call the store transaction as a method
  - fix(veil): name the connector module and report undecodable tables without a
    swallow
  - fix(hub): satisfy the gates for the connections-backed openapi connectors
  - feat(hub): serve openapi connectors from the veil connections core
  - feat(veil): connection labels, owner test calls and cleanup visibility
  - feat(veil): connection records with updates, effects and typed calls
  - fix(oyster): classify the sign-in callback route and update the settings
    fixtures
  - feat(veil): oauth credentials for connections

## 0.4.0

### Minor Changes

- Changes since 0.3.0:

  - feat(oyster): serve agent servers through veil connections
  - fix(oyster): declare the model-key routes and keep route law clean
  - feat(oyster): bring your own model key on standalone Oyster
  - fix(veil): export the contract types the public ports expose
  - fix(veil): export the refusal code type its error exposes
  - fix(veil): drop the unused vault type re-export
  - fix(veil): drop the private applyPlacement re-export
  - fix(veil): forward connection request bodies as bytes and keep error causes
  - feat(veil): connections core with sealed custody adapter

### Patch Changes

- @fungi.computer/forage@0.3.1

## 0.3.0

### Minor Changes

- Changes since 0.2.1:

  - fix(veil): follow one pinned OFAC download redirect
  - feat(veil): add read-only snapshot provider routes
  - fix(veil): distinguish unavailable credential methods
  - fix(veil): disallow hosted Claude subscription login

## 0.2.1

### Patch Changes

- Changes since 0.2.0:

  - fix(release): inline Gitleaks fixture allows

## 0.2.0

### Minor Changes

- Changes since 0.1.0:

  - feat(stranger): typecheck each public entry in its own environment
  - fix: cover Computer and Oyster packed dependency closures
  - feat(oyster): public release 0.2.0

### Patch Changes

- Updated dependencies
  - @fungi.computer/cairn@0.1.0

## 0.1.0

### Minor Changes

- Changes since 0.0.1:

  - perf(veil): build schemas on first use, not at import
  - feat(oyster): public release 0.1.0

## 0.0.1

### Patch Changes

- Initial public release of @fungi.computer/veil.
