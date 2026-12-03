# Compatibility testing

The published TypeScript `better-auth@1.7.29` runtime is the behavioral reference.
The client, reference server, passkey plugin and API-key plugin are pinned to
that version with committed `nub.lock` files. `capabilities.json` carries the single
committed `upstreamVersion`; `tests/compat/upstream_pin.rs` fails when any
manifest, lockfile, document, harness schema or fixture server restates a
different release, and both fixture servers report the release they reproduce
on `/__health`, which every scenario run verifies before comparing anything.

## Layout

Parity with upstream is established by one mechanism: the differential SDK
suite, which runs the official client against both servers and compares
everything they return and store. Unit and integration tests check the Rust
implementation on its own terms and do not claim parity; see
[../README.md](../README.md) for the tiers.

| Path | Contents |
| --- | --- |
| `main.rs` | Cargo target `compat`: the Rust side of this tier |
| `sdk.rs` | Starts both fixture servers and runs the SDK suite; one runner per scenario directory |
| `route_inventory.rs` | Fails when the Rust router's routes differ from `capabilities.json` |
| `upstream_pin.rs` | Fails when any manifest, lockfile or fixture names a different upstream release |
| `openapi_contract/` | In-process response-shape checks against upstream's generated OpenAPI contract; fast drift detection, not parity |
| `client-tests/tests/core/<area>/` | SDK scenarios for upstream's core API routes (session, user, account, password, social, ...) |
| `client-tests/tests/plugins/<plugin>/` | SDK scenarios per upstream plugin, named as upstream names it |
| `client-tests/tests/generated/` | Model-based lifecycle sequences |
| `client-tests/{environment,browser}/` | Process-environment pairs and Chromium checks |
| `client-tests/support/` | The scenario runtime, trace recorder and comparator |
| `client-tests/harness/` | Negative controls proving the comparator and gates detect drift |
| `reference-server/` | The pinned TypeScript runtime; `fixtures/` holds one configuration module per capability |
| `rust-server/` | The Rust fixture package; `src/fixtures/` mirrors the reference server's fixtures |
| `capabilities.json` | Every upstream route with the scenarios that prove each evidence category, or why there are none |

Keep tests focused on observable behavior and independent contracts. Comparator
negative controls belong in the harness because they catch false passing results;
one-off diagnostics of dependency internals and checks of comment wording do not.

## Running the suite

```bash
devenv shell -- ./scripts/compat.sh
# or, from the repository root:
nub run test:compat
```

CI does not run this suite; it is too slow and resource-hungry for every push.
Native tests (`./scripts/check.sh`) protect behavior between runs, and the
differential suite runs once before merging. It installs nothing: run
`nub install --frozen-lockfile` in `reference-server/` and `client-tests/` first.
It formats, lints and type-checks the Vitest harness running on Node through Nub, runs the harness negative
controls, the complete SDK scenario directory against both store adapters,
process-environment cases and Chromium tests, then checks each adapter's evidence.
Every dual-server comparison runs through the official client against both
fixture servers on allocated ports started and stopped by the Rust orchestrator;
there is no in-process shape-only comparison layer with tolerated differences. Default and `axum,seaorm,redis-cache` configurations are tested;
`rustls,axum,seaorm,redis-cache` is also compiled without default features.
The excluded Rust compatibility server is built, formatted, and tested. Its
SQLite regression verifies that connection maintenance retains migrated tables
and persisted user identity throughout the fixture lifetime.
Missing reference dependencies or an unavailable server fail this gate.
Normal fixture processes explicitly use production mode. The `environment/`
suite starts fresh pairs for `NODE_ENV=dev`, `development`, `test`, and production
with `TEST=0`, checking the dependency's process-initialization behavior. Run it
alone with `tests/compat/client-tests/run-against-both.sh environment` inside the
development shell.

The Redis storage scenarios use two disposable Redis 7 servers.
`BETTER_AUTH_TEST_REDIS_URL` selects the standard server.
`BETTER_AUTH_TEST_LEGACY_REDIS_URL` selects the one started with
`--rename-command GETDEL ''`. Run `tests/core/session/redis-storage.test.ts`
against one adapter at a time with those variables set. The test reads
server-wide command counters, so keep the two servers reserved for that run.

Each SDK scenario runs against TypeScript and then Rust and defaults to a
60-second test deadline, including real password hashing and multi-step tables.
Workers take the next scenario file from a shared queue, prioritizing measured
slow files in `scenario-costs.json`; every discovered file still runs. Each pair
owns separate fixture databases and process-global state, and executes its files
and scenarios serially. The default budget reserves two CPUs and 4 GiB of
available memory, estimates 1.5 GiB per pair, and caps concurrency at 16 pairs.
Linux cgroup memory limits also constrain that budget; hosts without memory
measurements default to at most four pairs.

`./scripts/compat.sh` shares that total budget between concurrent SQLx and SeaORM
runs, using separately compiled fixture executables and evidence namespaces.
Standalone SDK owners use the budget for their selected adapter. Set
`BETTER_AUTH_COMPAT_JOBS=1` for serial execution or choose 1–32 pairs explicitly.
Full-suite evidence is cleared once per adapter and checked only after all its
workers finish. A passing adapter cannot supply another adapter's receipts.
The Rust fixture uses optimized production code and one Tokio event loop, and
resolves its complete Axum router once before accepting connections. Scenarios
can override that deadline; assertions about protocol timeouts and lifetimes
remain independent. A cold run builds both fixture executables first.

The shared Rust style supplies nextest, Clippy, rustfmt, and Mr. Boxington.
The style input is private and requires GitHub SSH access. `scripts/check.sh`
combines the Rust and compatibility gates. `devenv.lock` pins all
tools, including Nub 0.9.6, Node 24 and Chromium. The compat projects declare empty
workspace lists to keep their installs and lockfiles independent of the docs workspace. Update the style with `devenv update rust-style`.
Outside devenv, run `nubx playwright install --with-deps chromium` in
`client-tests/` before browser checks.


## What the tests establish

- Rust tests cover storage, plugin logic, integration routes and feature builds.
- SDK scenarios run sequentially within isolated TS/Rust worker pairs against
  fresh fixture state.
  Their values, response shapes, status codes, redirects and cookie attributes
  are compared. The full runner discovers `tests/`, so new directories join
  the gate automatically.
- The comparator retains all fields and array elements. Generated identifiers
  and opaque tokens use a bijection: repeated references and token rotation
  must agree. Provider/configuration IDs remain literal. Dates must be valid
  and lifetimes must agree within a 1.5-second execution tolerance. Only the
  configured local server origins and known URL entropy are normalized.
- `tough-cookie` handles expiry, deletion, domains and paths. Cookie security
  attributes are compared without exceptions. Chromium separately
  checks real browser session persistence, HttpOnly behavior and logout.
- React scenarios in `client-tests/tests/core/react/` render the official
  `better-auth/react` session and organization hooks in Chromium. They observe
  subscriptions after authentication and organization mutations, multi-session
  selection and revoked-session fallback, admin impersonation/restoration, and
  two-factor enrollment, redirect delivery, proof completion and disablement.
  Empty role-query selectors fall back to the active organization/current user;
  successful endpoint reads refresh mounted organization, member and role data
  after a role mutation with client notification suppressed.
  The mounted passkey-list hook observes genuine software-signed registration
  through the React endpoint client, rename, rejected deletion and deletion.
  This does not substitute for browser WebAuthn enrollment UI coverage.
  Deferred-refresh errors recover through an explicit refresh. Unchanged session
  values synchronize on completed HTTP reads rather than fixed timer delays.
  A custom fetch implementation
  sends requests through the traced HTTP actor and its cookie jar. The separate
  browser scenarios own browser cookie acceptance.
- Explicit `Host` and `Sec-Fetch-Mode` probes use Node's HTTP socket transport
  because Fetch can rewrite those headers. They retain the same actor cookie jar,
  redirects, response tracing and strict comparator. Live HTTP echo regressions
  verify the received headers, rather than inferring them from a Request object.
  Stream probes use Node's required half-duplex request option.
- Password scenarios import actual hashes produced by each runtime into both
  fixture stores, then exercise official-client sign-in, Unicode normalization,
  incorrect passwords, credential replacement, and persisted account ownership.
  Test-only password controls stay outside the public authentication router.
- A software ES256 authenticator produces valid registration and authentication
  signatures. The passkey scenario checks persisted credentials, ownership
  rejection, counter updates, replay rejection, rename and deletion.
- Account-cookie scenarios authenticate actual compact encrypted cookies with the
  published decoder and retain their complete protected headers and payloads.
  The explicit evidence container tracks random JWT IDs, token rotation and
  repeated claims without normalizing application JWT-shaped data.
- Compact session-cache evidence authenticates complete cookies with the
  published decoder, retains raw ordered chunk cookies and attributes, and
  compares the full user/session projection, version and effective lifetime.
  Cached endpoint reads and physical session storage are separate contracts.

- OAuth proxy evidence uses two real local auth instances and a deterministic
  provider that verifies the actual PKCE exchange. It decrypts and retains the
  complete original package, state and profile, including all relationships and
  callback URL components.
- Harness negative controls deliberately corrupt identity relationships,
  lifetimes, redirects, array structure and cookies. A live HTTP/SDK canary
  confirms wrong session ownership and removed cookie protection are detected.
- The scenario gate classifies every comparator difference as client-visible
  (`observation…`) or raw transport (`traces…`) drift and fails on anything
  outside those roots, so a comparator helper cannot report a finding under a
  path the gate would discard. `harness/classification.test.ts` reproduces the
  former API-key-row regression through the real classifier. Every difference
  fails the scenario; there is no exception filter. Negative controls use the
  comparator's actual trace paths, including cookie scopes, status codes and
  redirect locations.
- Agreement only counts when the reference served the scenario.
  `support/oracle.ts` fails a passing comparison when the TypeScript run made
  no request, hit an unrouted auth path (better-call's empty 404: a mistyped
  path 404s identically on both servers), or got a fixture control's generic
  `{"message":"Internal server error"}` (any thrown error collapses to it, so
  agreement says nothing about which error). Scenarios that do this on purpose
  declare it next to the call:
  `{ oracle: { unroutedRequests | collapsedFixtureErrors: "<reason>" } }`.
  The evidence gate fails on a declaration its scenario no longer needs.
  Upstream's own 5xx responses are not exempted: they are behavior Rust must
  reproduce, and the comparator already checks their bodies.
- Every scenario starts from empty storage. After `/__test/reset-state` the
  runner reads `/__test/residue` (row counts of every non-empty table in the
  fixture's primary SQLite database) on both servers and refuses to run on
  leftovers. This caught `twoFactor` rows surviving the TypeScript reset and
  hook receipts surviving the Rust one. Secondary in-memory stores and
  per-fixture receipts are still each fixture's own `reset()`.
- Read controls distinguish "absent" (a JSON 404 from the fixture) from "not
  served" (an empty 404): a control route missing on one server throws instead
  of reading as `null` on both.
- `harness/registration.test.ts` requires every file under `tests/` to register
  through `compatScenario`; files that compare the runtimes directly are listed
  there with the reason, and `.skip`/`.only`/`.todo` are rejected.
- `support/profiles.ts` is the runtime registry of configuration profiles. The
  `core/profiles` scenario requests `/ok` under every registered profile on both
  servers, so a profile served by one runtime only, or a typo in a profile name,
  fails before any scenario depends on it.
- Every public authentication response body, including successful responses that a scenario discards,
  is retained and compared by value through the identity bijection. All response
  headers are compared except the explicit transport fields `date`, `server`,
  `connection`, `keep-alive`, `content-length` and `transfer-encoding`.
  `set-cookie` is compared as structured cookie evidence. CORS, cache policy,
  content-type parameters and application headers remain observable. Private
  fixture controls retain transport shapes and use their scenario's typed state
  observations; internal ciphertext and callback receipts are not public wire contracts.
- Runtime clock normalization retains field and entity provenance. Later session
  observations can use their actual sign-in issuance window; user updates require
  the actual previously issued session cookie. Session expiry remains tied to its
  creation/update clock or an explicit scoped expiry control. Clock comparisons
  retain the existing 1.5-second tolerance; this is not subsecond timing proof.

Concurrent request scenarios may use separate instances of the same tracing
fetch and record both complete observations through `ctx.recordTransport` in
success/rejection order. This describes unordered outcomes without comparing
network completion order. Every request, complete response, status, policy header
and cookie attribute remains in the canonical trace comparison; returned values
and stored state share its identity graph.

The browser fixture uses local HTTP. Production HTTPS/Secure-cookie deployment
behavior is not claimed by that test. Structural route evidence is also not a
claim that every behavior of an endpoint has been tested.

The OAuth resource policy owner also exercises configured `cachedResources`
membership. The resource cache is module-global **by identifier**, even across
independently initialized databases: another store can consume the first store's
cached policy. This quirk is intentionally preserved, not isolated per plugin.
Nonmembers remain live; misses are not cached; there is no TTL or size policy.
Only successful admin resource create/update/delete evict, after the write (update
evicts before its response re-read). Reads, links/unlinks, denied/failed writes,
init and seeding do not evict. Lazy seeding still precedes a cache hit. Opaque
validation's separate live custom-claim lookup is not routed through this cache.

## Assurance of the combined suite

The assurance runner evaluates what the suite can establish, including missing
tests and missing assertions. It is an explicit command; CI routing is unchanged.
Install both Nub projects with their frozen lockfiles and run inside `devenv shell`:

```bash
cd tests/compat/client-tests
nub run assurance:inventory
nub run assurance run --budget 12
```

`run` builds and owns the Rust fixture, instruments the pinned upstream fixture,
runs the selected SDK scenarios, and runs an upstream-versus-mutated-upstream
campaign with clean executions before and after it. The strict command exits
nonzero while any in-scope obligation lacks evidence. `--report-only` permits
coverage gaps for exploration; broken execution still fails. The default budget
is a bounded sample, and every unrun mutation stays unresolved. Use repeated
`--tests tests/path.test.ts` or `--mutation ID` for focused work. With `--jobs N`,
each mutation worker uses its own fixtures. The default is one worker. For example:

```bash
nub run assurance run --report-only --budget 5 \
  --tests tests/core/password/password.test.ts \
  --tests tests/core/user/user.test.ts
nub run assurance:mutate --tests tests/core/password/password.test.ts \
  --mutation 'npm:better-auth/dist/api/routes/password.mjs#omit-effect:6479:6541' \
  --report-only
```

Use `--suite-jobs N` to split selected test files across independent fixture
pairs using the measured file costs in `scenario-costs.json`. Each pair runs
its files serially and writes its own journal under `parity/shard-N/` or the
pristine campaign phase's shard directory. The runner builds the Rust fixture
once and combines the shard receipts in its report. Use `--skip-mutations` for a
baseline-only batch. `--jobs` controls concurrent mutation replays.

Run environment scenarios in their own campaign with `--tests environment`.
Choose `--fixture-env dev`, `development`, `test`, `test-flag`, or `trusted-origins`. The default
`test-flag` mode starts the fixtures with `NODE_ENV=production` and `TEST=0`.
The `trusted-origins` mode also sets `BETTER_AUTH_TRUSTED_ORIGINS`.
The `base-url` mode supplies both `BETTER_AUTH_URL` and `BASE_URL` to check precedence.
Use `secret-primary`, `secret-legacy`, and `secret-rotation` with
`environment/secret-configuration.test.ts` to cover the signing key environment
variables. Each process receives its own fixture keys.
The mutation baseline, variants, and confirmation use the same environment.

The runner records published SDK code executed in Vitest and merges it with the
matching server coverage. Each scenario phase has its own coverage window.
During a source mutation replay, the reference SDK evaluates the original
expression and the comparison SDK evaluates the mutation.
Fixture and SDK processes share instrumented code keyed by the pinned inventory,
Node version, transform implementation, and exact input bytes. Coverage windows,
fixture state, and execution receipts belong to each run.
Workers read a runtime manifest with source hashes and probe locations. A source
mutation replay loads the selected variant from its own manifest.

After the clean baseline, the runner first replays the selected scenarios named
by the mutation's contracts. When a mutation has no selected contract scenario,
the runner can try a few scenarios that reached the upstream source line or
observed the response field, including witnesses from different files. Focused
replays open the files recorded for those scenarios by the clean baseline. A
focused replay counts only when the scenario
reaches the mutation and fails a behavioral assertion. The runner replays the
full selected suite when the focused replay does not detect the mutation. Clean
runs of the full selected suite remain required before and after the campaign.
Use `--focused-mutations-only` for an initial pass over a large batch. Mutations
without a shortlist stay unrun, and an inconclusive replay retains its journal
and stays unresolved. Run another campaign when a gap needs a broader replay.

Each command owns a fresh directory under `artifacts/assurance/`, containing:

- `harness-controls.json` and `.log`: the harness negative controls run before
  fixture execution. Missing, failing or stale controls prevent a complete report;
  the fingerprint includes the controls themselves.
- `inventory.json`: an independent denominator from the SHA-256-pinned source
  archive in `../upstream-source.json`, authenticated published npm archives,
  public exports/options, repository source files, upstream test templates,
  static branch arms/functions and source mutation candidates. Installed package
  bytes must match the committed Nub lockfile's npm integrity. Unloaded modules
  remain in the branch denominator. Parameterized tests are counted as templates,
  not guessed expanded cases. Optional chains, loops and catches not measured by
  Istanbul are explicit unmeasured obligations. Each explicit `?.` operator
  contributes one decision to the inventory.
- `execution.json` identifies the baseline receipts and any mutation campaign.
  Each `suite.json` records the execution fingerprints and SHA-256 digest of
  its `events.jsonl` journal. The runner streams registered and completed
  scenarios and their oracle coverage from that journal. Parity runs
  also record the tested Rust executable and build-input fingerprints. A complete
  report requires a fixture built by the assurance command. An executable supplied
  through `COMPAT_RUST_EXECUTABLE` can be used with `--report-only` for exploratory
  runs. Set `BETTER_AUTH_COMPAT_BACKEND=seaorm` to build the SeaORM fixture. Only
  passing dual-fixture scenarios contribute coverage. Startup and reset execution
  are cleared before each scenario. Changed inputs, missing acknowledgements and
  incomplete runs fail. Managed server processes use the production SDK fixture
  settings and the oracle's loopback Salesforce transport.
- `campaign/mutations.json` records verdicts and links them to the suite journals
  for the pristine executions and mutation attempts. It includes reached and detected source/response mutations,
  survivors, unreachable changes, unchanged targets, inconclusive executions and
  unrun candidates. Source mutations negate conditions, alter comparison boundaries
  or omit persistent/delivery effects during the measured scenario window. Fixture
  initialization and reset use the original source. Response mutations remove or change fields,
  status, headers and cookie protection. A detection requires a behavioral failure
  in the same scenario that reached the changed behavior. Startup failures, generic
  exceptions, timeouts, stale evidence and unrelated failures never count as kills.
  `--verify-exact-json` also replays JSON field mutations against complete response
  assertions. A scenario can define its expected JSON before issuing the request
  with `expectedJson` on `ctx.rawRequest` or `assertExactJsonModel`. It can also use
  a response from a different method or route as the comparison input.
  OpenAPI scenarios can read that document from a direct JSON response or from
  the reference page's JSON script. The report applies the same JSON mutation
  operators to both pristine runs and credits a detection when the same scenario
  rejects the change in each run. Automatic process replays skip JSON changes
  already rejected by a complete baseline assertion. Those changes stay in
  the report and require the independent confirmation. Explicit
  `--mutation` selections still request a process replay.
- `report.json`: uncovered branches/functions, unmapped upstream obligations,
  unproven contracts, unresolved mutations and explicit scope exclusions. There
  is no percentage that can compensate for a missing obligation.

`../assurance-contracts.json` binds exact upstream anchors to named test owners and
required mutations. Start with the reset-delivery, single-use and account-deletion
contracts; other obligations intentionally remain unmapped until reviewed. A
matching route or test name alone does not create a semantic binding. New upstream
exports, options and source files enter the denominator even if our tests never
mention them. The runner instruments installed pinned distributions, including
dependencies of the reference server's dependencies. It inventories the rest
from their integrity-pinned npm archives. The policy excludes zero packages and
zero surfaces. The report gives each package's total and pending entries by kind
and retains the identifiers for individual gaps.
An explicit named re-export can share the contract of the same upstream binding
when its relative module or pinned package entrypoint resolves uniquely. Runtime
exports and declaration exports resolve through their respective module files.
An option in a published declaration can share the mapping of its source option
when the module, qualified name and declaration shape match uniquely. The report
records the source of each derived mapping. A test file can share the mappings of
its tests once every discovered test in the file has a contract. Package exports,
ambiguous bindings, and files with no discovered tests still require a mapping.
The runner measures optional access when it can preserve short-circuiting,
receivers, and native diagnostics. It measures loop conditions and entry into
iterator loops and exception handlers. `measuredControlFlow` links each original
source anchor to the measured branch arms. Explicit contracts keep their scenario
and mutation requirements.
Equivalent mutations require explicit, reviewed reasons; survivors are never
automatically classified as equivalent.

The generated lifecycle family explores two users, four actors, saved-cookie
replay, expiry, password changes/resets, revocation and deletion across default,
disabled-refresh and deferred-refresh profiles. Every action checks physical
user/account/session state and probes every issued cookie. It complements the
handwritten plugin/configuration scenarios; it does not generate all possible
plugins, configurations, storage backends or schedules.

```bash
nub run assurance:generate --seed 42 --steps 50 --profile session-deferred
nub run assurance replay --replay artifacts/assurance/RUN/replay.json --report-only
nub run assurance shrink --replay artifacts/assurance/RUN/parity/replay-0.json --budget 100
nub run assurance:report --directory artifacts/assurance/RUN
nub run assurance:report --directory artifacts/assurance/RUN --include-run artifacts/assurance/OTHER_RUN
```

Repeat `--include-run` to produce `combined-report.json` from focused runs.
Each run must have the same pinned upstream inventory, current harness and build
inputs, and the same Rust backend. The report verifies each retained fixture
binary and each run's controls, baseline, confirmation, and mutation results
before combining evidence. A wire mutation discovered in any included baseline
remains in the combined report until resolved. Use an inventory surface's exact
`id` in a contract when the source, kind, and name match several records.

For a scope using local, harness-owned fixtures, collect a reference campaign once
with `assurance mutate --record-reference-scope --report-only`. Run managed
`assurance run --record-reference-scope --skip-mutations --report-only` for each
backend with identical test selection and shard count. Use the same checkout,
Node runtime and launcher environment apart from `BETTER_AUTH_COMPAT_BACKEND`.
Attach the reference to each parity run with
`assurance report --directory PARITY_RUN --reference-run REFERENCE_RUN`.
The verifier checks the original journals, controls and fresh-process
confirmation. It writes the reference run ID, receipt digest and the backend's
differential evidence to `shared-reference-report.json`. External test services
require their own provenance and are outside the supported shared scope.

Failed generated cases save their symbolic actions as replay files without
ephemeral credentials. Reduction accepts only the same behavioral failure with
valid execution evidence, and records budget exhaustion. State comparison is
provided by explicit persisted-state observations and the generated model;
mutation survival exposes side effects that existing assertions fail to observe.
No universal database snapshot or exhaustive configuration/concurrency exploration
is claimed. `--reference-only` uses two upstream fixtures to validate the harness
and is labeled as such; it cannot establish Rust compatibility. Even a completed
report would establish evidence only within its declared inventory, mutation
operators and scope, not a mathematical proof over every possible input.

## Capability inventory and coverage

`capabilities.json` records the union of Rust routes and the pinned upstream
`all-in` plugin profile together with core/aligned profiles (plugin overrides
cannot hide core methods). HTTP method is part of identity; parameter names are
normalized to `{}`. Device authorization is included in the Rust fixture.
Server-only functions and plugins outside that profile are not HTTP inventory
entries. The file explicitly marks routes absent from Rust and missing evidence.
The differential gate also compares route declarations for Expo, OAuth popup,
the OAuth provider, SSO and SCIM against the pinned runtime. The companion check measures
methods and paths. The SDK scenarios exercise their behavior.

Each route has four evidence categories: success, rejection, authorization
(a 401/403 or ownership denial) and state (a scenario that declares the
transition and asserts the stored result). Every category holds one of:

- scenario names, all of which must pass against both servers and produce that
  evidence;
- `{ "notApplicable": "<reason>" }`, when the route cannot exhibit it, such as
  authorization on a public route;
- `{ "knownGap": "<reason>" }`, when evidence is missing. The gate prints every
  known gap, and regeneration replaces a gap once a scenario produces the evidence.

An empty category fails the gate, so absence is always either explained or
listed. Regeneration preserves existing requirements and refuses missing
scenarios, removed routes and duplicate declarations.

The capability gate verifies the core and bundled plugin routes in
`capabilities.json` and the differential evidence listed for them. A companion
route check compares installed upstream packages with Alibi's registrations and
the [missing companion routes](missing-companion-routes.json). The assurance
runner tracks evidence for configuration options, server-only APIs, hooks, and
plugin combinations. The [parity audit](PARITY-BACKLOG.md) records open work.

To update the inventory deliberately after adding routes or tests:

```bash
mkdir -p coverage
nub tests/compat/reference-server/generate-openapi.mjs --profile all-in --format routes --output coverage/upstream-routes.json
BETTER_AUTH_UPDATE_CAPABILITIES=1 cargo nextest run --test compat route_inventory::
BETTER_AUTH_UPDATE_CAPABILITIES=1 cargo nextest run --test compat sdk::tests::full_client_compat --run-ignored only --no-capture
```

Review the resulting `capabilities.json` diff, especially removed requirements.
`compat.sh` clears the update flag and always enforces the committed inventory.
Reports are written to `client-tests/artifacts/`. TypeScript source and browser
behavior are tracked through capability evidence and their own assertions.

## Focused checks

The MongoDB tests use disposable databases on a replica set. Set
`ALIBI_MONGO_URL` and install the pinned `reference-server/` dependencies
before running the native cases. The published adapter probe uses the same
replica set and gets a separate database for each ID mode.

```bash
devenv shell -- cargo test --features mongodb --test mongodb_adapter -- \
  --ignored --skip mongodb_commit_recovery_matches_the_published_adapter
```

The commit recovery probe injects command failures on an isolated replica set
started with `enableTestCommands=1`. Set `ALIBI_MONGO_FAILPOINT_URL` to that
replica set and run the probe with the same pinned reference dependencies.

```bash
devenv shell -- cargo test --features mongodb --test mongodb_adapter \
  mongodb_commit_recovery_matches_the_published_adapter -- --ignored
```

The standalone framework probes install their own pinned host dependencies.
Run `npm ci` and `npm test` from `fixtures/next-host/`,
`fixtures/sveltekit-host/`, or `fixtures/start-hosts/`. The last fixture
starts SolidStart and TanStack Start for React and Solid. Each host compares
the responses or cookie writes from both integrations.

The Lynx session probe runs the published client in Lynx's official test
runtime. With both auth fixtures running, set `AUTH_BASE_URL_TS` and
`AUTH_BASE_URL_RUST` and run `npm ci` and `npm test` from
`fixtures/lynx-host/`.

The D1 probes compare schema metadata, the credential flow, and organization
invitation acceptance against the published Kysely adapter on Miniflare. They
also cover the Rust store's concurrent verification, API-key, and team writes,
mapped schema changes, and Stripe migration. Run `npm ci` in
`fixtures/d1-host/`, then run the tests from the repository root.

```bash
devenv shell -- cargo test --features sqlx-d1 --test d1_adapter -- --ignored
```

The Drizzle probes open the same SQLite database with the published Drizzle
adapter and each Rust store. They cover text dates and integer-millisecond dates
from the pinned generator, including credential, session, and verification flows.
Declare the core clock fields as `i64` or `Option<i64>` on Rust entities that
map to integer-millisecond columns. Install the pinned `reference-server`
dependencies first.

```bash
devenv shell -- cargo test --test drizzle_adapter drizzle_sqlite -- --ignored
```

The Drizzle PostgreSQL probes run the pinned CLI's schema through Drizzle Kit,
then share the resulting tables between the published adapter and each Rust
store. Set `BETTER_AUTH_TEST_POSTGRES_URL` to a disposable database where the
test user can create and drop schemas.

```bash
npm --prefix tests/compat/fixtures/drizzle-host ci
devenv shell -- cargo test --test drizzle_adapter drizzle_postgres -- --ignored
```

The Prisma probes use the pinned CLI to generate the auth schema and Prisma
7.10.1 to generate the client and migration SQL. The SQLite probes compare
both timestamp formats supported by the `better-sqlite3` driver. Install the
pinned `reference-server` dependencies first, then run these from the repository
root.

```bash
npm --prefix tests/compat/fixtures/prisma-host ci
npm --prefix tests/compat/fixtures/prisma-host run prepare-probe
devenv shell -- cargo test --test prisma_adapter prisma_sqlite -- --ignored
```

The PostgreSQL probes run the same exchanges using the published Prisma adapter
and its PostgreSQL driver. The generated `TIMESTAMP(3)` fields map to
`chrono::NaiveDateTime` on the Rust entities. Set `BETTER_AUTH_TEST_POSTGRES_URL`
to a disposable database where the test user can create and drop schemas.

```bash
npm --prefix tests/compat/fixtures/prisma-host run prepare-postgres-probe
devenv shell -- cargo test --test prisma_adapter prisma_postgres -- --ignored
```

The MySQL probes use SeaORM with the pinned CLI's Drizzle and Prisma schemas.
Model Drizzle's `TIMESTAMP(3)` fields as `chrono::DateTime<chrono::Utc>` and
Prisma's `DATETIME(3)` fields as `chrono::NaiveDateTime`. Set
`BETTER_AUTH_TEST_MYSQL_URL` to a disposable database where the test user can
create and drop databases.

```bash
npm --prefix tests/compat/fixtures/drizzle-host ci
npm --prefix tests/compat/fixtures/prisma-host ci
npm --prefix tests/compat/fixtures/prisma-host run prepare-mysql-probe
devenv shell -- cargo test --features seaorm-mysql --test drizzle_adapter --test prisma_adapter mysql -- --ignored
```

Prisma uses its platform schema engine during preparation. On NixOS, set
`PRISMA_SCHEMA_ENGINE_BINARY` to the engine matching the pinned Prisma release.

The SQL Server probe compares the Rust catalog against the pinned Kysely
adapter and compares typed core and JWT key-ring storage against the published
Better Auth runtime. It also exercises native transactions, `OUTPUT` postimages,
and concurrent single-row consumption on SQL Server. Run `npm ci` in `fixtures/mssql-host/`
and set `ALIBI_MSSQL_TEST_CONFIG` to a JSON object with `host`, `database`,
`username`, and `password`. The optional `port` defaults to 1433.
`trustServerCertificate` can be set for a local self-signed instance. Use a
disposable database with permission to create tables, views, and schemas.

```bash
devenv shell -- cargo test --features mssql --test mssql_adapter -- --ignored
```

Run these in `devenv shell` after installing both projects with
`nub install --frozen-lockfile`:

```bash
nub run --cwd tests/compat/client-tests format:check
nub run --cwd tests/compat/client-tests lint
nub run --cwd tests/compat/client-tests typecheck
nub test --cwd tests/compat/client-tests harness
tests/compat/client-tests/run-against-both.sh plugins/passkey
tests/compat/client-tests/run-against-both.sh browser
tests/compat/client-tests/run-against-both.sh tests/plugins/organization/teams.test.ts
./scripts/compat.sh
```

The script passes focused directories and files to `selected_client_compat` using
`BETTER_AUTH_COMPAT_PATHS`. Paths are relative to `client-tests`. Directory
shortcuts omit the `tests/` prefix. For example, `plugins/passkey` selects
`tests/plugins/passkey`.

The Rust orchestrator starts and checks both servers on allocated ports and
stops them on completion. Direct Nub scenario runs require running reference
and Rust servers; configure `AUTH_BASE_URL_TS` and `AUTH_BASE_URL_RUST`.

## One-time tokens

`devenv shell -- cargo nextest run --test compat sdk::tests::plugins_one_time_token_client_compat --run-ignored only --no-capture` runs the official client against the pinned TypeScript and Rust fixtures. Four explicit profiles exercise plain and hashed storage, no-cookie consumption, server-only issuance and response headers. The scenarios assert stored session ownership, expiry, revocation, replay and newest-generation invalidation.

This database-backed integration uses persisted sessions and verification records. Secondary-storage-only sessions remain a separate integration boundary.

## Managed JWT capability

`tests/plugins/jwt` uses the official `jwtClient` and pinned JOSE 6.2.12 to check public
JWKS, all five asymmetric signing algorithms, complete authenticated user claims,
get-session response headers, configured claims/path/header settings, encrypted
and plain private-key persistence, signing-key rotation and public grace periods.
Trusted signing and verification run through fixture-only server controls.

Run `./tests/compat/client-tests/run-against-both.sh jwt` for this family.
Automatic JWT-backed core session cookie caching remains a separate integration
boundary; the managed-keyring plugin exposes no inactive cache option.

The JWT family also exercises normally refreshed token middleware, suppressed
and deferred reads, original completed-handler snapshots, API-key session
ownership and exact exposed-header ordering. Payload callbacks receive the
complete nested session response, including deferred `needsRefresh`; direct
get-session hooks observe the original stored snapshot.

Organization-team checks use dedicated teams, no-default-team, request-dependent
limit, and removable-final-team configurations under `/__test/profiles/`. Private
fixture controls inspect persisted organization state and invoke typed server-only
team APIs; public flows use the official client and its cookie jar.

Dynamic-role checks add disabled, quota, missing-access-control, delegated-role,
and asynchronous-policy profiles. They inspect stored permission JSON, tenant
scopes, member assignments, API-key authority, and controlled overlapping
permission-cache reloads.

SIWE checks use the official `siweClient`, independent signed EIP-191 messages,
and a local ERC-1271 JSON-RPC provider. They compare wallet/account/session
ownership, nonce expiry and single use, email reservation, callback context,
ENS behavior, bans, and overlapping verification. Run
`devenv shell -- cargo nextest run --test compat sdk::tests::plugins_siwe_client_compat --run-ignored only --no-capture`.

Native user-list filters accept `UserFilterValue::Scalar(String)` or
`UserFilterValue::Multiple(Vec<String>)`; existing scalar native callers can use
`filter_value: Some("value".into())`. SeaORM binds array filters to actual model
columns. `AuthEntity` derives bindings for declared application fields, including
physical column renames. Manual `SeaOrmUserModel` implementations can override
`list_users_column` to add typed plugin/application columns.

## Reusing upstream tests

The client bridge reads original callback bodies from the verified source
archive. It supports suites with default client setup and named cases whose
fixtures supply equivalent test bindings. The default instance bridge creates a
test user and supplies a request-scoped cookie to the published client during
`runWithUser`. It can also forward original handler requests to each fixture.
The pending batch includes error page, session, direct sign-in, user update, and
account selection callbacks. A successful paired run records the upstream file and
case hashes after both callbacks finish. The report resolves those hashes
against the independently built inventory. A scenario can share a fixture across
multiple cases. The report requires a unique, valid receipt for every case in
the group.

For synchronous utility suites, one request per runtime returns the results
for all inputs. The bridge executes the original assertions over those results
and records a source receipt after every row of each upstream case passes.

The earlier `better-auth@1.7.6` audit found 98 non-adapter test files in
`packages/better-auth` (2,382 cases) plus 551 cases in `@better-auth/core`.
They are not an HTTP conformance suite: every file constructs its own
`betterAuth(options)` through `getTestInstance`, 53 of 98 files call server-side
`auth.api.*` functions in-process, 36 reach into `auth.$context`, 20 drive fake
timers, 19 read or write the adapter directly, and 13 spy on internals. The
official client in those tests is wired to `auth.handler` through
`customFetchImpl`, never to a socket. Pointing that suite at the Rust server
would need a bridge that maps each file's `options` onto a running fixture
configuration, translates `auth.api.*` and adapter calls into control routes and
replaces timer manipulation with clock controls. That is what the explicit
`/__test/profiles/*` configurations and `/__test/*` controls here do by hand,
scenario by scenario, with both runtimes compared instead of one asserted.
Upstream test files remain the primary source when writing a scenario; the
`// Upstream reference:` markers in Rust tests and the per-capability audits
record which ones each flow reproduces.

## Supported scope and remaining behavior

The [parity audit](PARITY-BACKLOG.md) records current differences and evidence
gaps. The [implementation ledger](IMPLEMENTATION-LEDGER.md) records earlier
validation runs. The closed [GitHub triage index](https://github.com/cschmatzler/alibi/issues/234)
links issues from the earlier 1.7.6 audit.

The stateful compact-cache implementation exposes `CookieCacheConfig` with a
floating-point maximum age and async version callback. Created callbacks receive
actual model references; stored/cached reads receive their filtered public
projections. Selected ordinary endpoint guards use cached projections.
`AuthContext::require_session` retains physical authorization. The suite also
exercises JWT and JWE caches, stateless sessions, and OAuth proxy completion
with database and cookie state.

OAuth account encryption uses the pinned SHA-256/XChaCha20-Poly1305 wire format.
Previously persisted native AES ciphertext has no live fallback and is not
silently migrated. The installed-data conversion boundary is tracked in
[issue #190](https://github.com/cschmatzler/better-auth-rs/issues/190).
