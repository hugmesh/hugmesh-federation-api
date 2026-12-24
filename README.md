# hugmesh-federation-api

The platform's **dynamic-federation registry / DB / manifest API**. It is the
authoritative catalog of federated remote modules and the runtime contract the
Angular host shells bootstrap from. A reactive Spring Boot (WebFlux + R2DBC)
backend service that:

- hosts the `federation_modules` registry (the canonical list of remote shells,
  fragments and optional services that make up a brand's UI);
- serves the **runtime manifest** the Angular host bootstrap feeds into
  native-federation's `initFederation(...)`, so new remotes appear **without
  redeploying** the host shell;
- exposes a **public capabilities projection** a logged-out host reads to
  grey-out optional services that are absent / disabled;
- resolves **vanity subdomains** (`<username>.<domain>`) to a user's public
  profile fragment;
- stores per-user content-hash-versioned module **bundles** for the
  `hugmesh-remote-fragment` pods to *sync-and-serve-static*;
- owns the platform-wide **moderation + kill-switch** surface; and
- gates a **username availability / confusable** check the registration mint
  paths consult.

It reuses two proven references: a DB-backed federation engine and the
`hugmesh-admin-bff-api` conventions. No new patterns were invented, and none were missed.

## Current State

> Snapshot as of 2026-11-04 (`main` at 44db3ea). ✅ shipped (merged to `main`) ·
> 🚧 in-flight · 🔭 planned.

- ✅ **On the unified org baseline.** Spring Boot 4.0.7 / Spring
  Cloud 2025.1.2 (Spring Framework 7 / Spring Security 7 / Jackson 3, Java 25 LTS,
  GraalVM-native-ready). It inherits `net.hugmesh:hugmesh-parent:2.10.0-beta.1`
  (a child of `spring-boot-starter-parent:4.0.7`) and consumes
  `net.hugmesh:hugmesh-commons:2.3.0-beta.1` for the shared security/tenancy
  primitives (`CasdoorAuthorities`, `DomainRegistry`, `PrincipalDomain`, `Roles`,
  `TenancyResourceServerConfig`). The local copies were deleted; see *Shared
  commons library*.
- ✅ **Pure Casdoor-JWT resource server, no login or session logic.** This
  service never mints, exchanges or refreshes tokens and holds no session state.
  It does **not** depend on `hugmesh-auth-core`, the account/session/MFA/Casdoor-admin
  core that only **user-bff** and **admin-bff** consume. The browser holds only an
  **opaque `bff_` session**; the gateway swaps `bff_` for the internal custody JWT
  *before* the request reaches a resource server, so a token arriving here is an
  ordinary, already-validated Casdoor JWT. This service re-validates it and maps claims with the
  commons converter. It sets an explicit `jwk-set-uri`, so the in-container resource server fetches keys without OIDC discovery
  against a possibly browser-only `issuer-uri`.
- ✅ **Multi-tenancy (domain scoping).** The tenant is keyed on the
  cryptographically-validated issuer (`iss` → one `DOMAIN_<x>`). Per-domain finders
  and the `SUPERADMIN` cross-domain bypass are enforced in code and in the QUERY (changeset `026`).
  A `RoleHierarchy` bean (`SUPERADMIN > ADMIN`/`MOD`/`USER`) is wired into method
  security, so `@PreAuthorize` gates (e.g. the username-availability controller) admit
  `SUPERADMIN` the same way the path-level rules do.
- ✅ **The federation surface is feature-complete for the scaffold's scope:** the
  manifest read path and kill-switch, the public `/capabilities` projection, vanity
  resolve and owner-scoped self-publish/unpublish (plus suspension 404),
  owner-scoped bundle storage (filesystem and S3/MinIO, upload size capped/413'd),
  the internal username/confusable gate (with a ROLE_ADMIN override escape hatch on the
  heuristic-match tiers), the human moderation workflow (recommend/refer/decide,
  plus a narrower ROLE_MATRIX/MASTODON self-service instance-block filing path),
  an automated system-findings queue for edge-AI content moderation, and the
  optional-service and static-union module seeds. MFA_SATISFIED authority parity is
  inherited from the commons converter and ships dark (`app.mfa.enabled`, default
  `false`, so the marker is never emitted). Two write surfaces carry an MFA
  step-up that is inert while the flag is off (see *Security*).
- ✅ **GitLab CI for tests and pen-tests** (`.gitlab-ci.yml`). The continuous-OWASP pen-test stages
  (Dependency-Check SCA + ZAP DAST + nuclei, advisory) extend the org-wide template
  from `hugmesh-generator`. **GitHub Actions has two workflows.**
  `.github/workflows/ci.yml` runs the suite (`./mvnw -B verify -DskipITs`) on every
  pull request and on a push to `main` or `release/X.Y` (see *GitHub CI*).
  `.github/workflows/release.yml` builds, signs and pushes the image to
  `ghcr.io/hugmesh/hugmesh-federation-api` on a push to `main` or `release/X.Y`, on a
  `v*` tag, or on manual dispatch, and never on a pull request (see *Releases*).
- Open items are in *Deferred / stubbed* and *Roadmap*. The vanity
  publish trigger, moderation auto-apply and the gateway allowlist entry for the
  public vanity and capabilities reads are shipped; the open entries are the
  platform-wide MFA flag (the step-up here waits on it) and the rest of the tailnet
  module class, whose registration write surface has shipped.

## Where it sits in the architecture

| | |
|---|---|
| **Tier** | Backend BFF / platform service (reactive Spring Boot, behind the gateway). |
| **Namespace** | `net.hugmesh.federation` (artifact `federation`; image built by GitLab CI, or by the GitHub release workflow, see *Releases*). |
| **Issuer / auth** | Casdoor JWT OAuth2 **resource server**. Tokens arrive already validated by the gateway; this service re-validates the JWT and maps Casdoor claims → Spring authorities with the **canonical converter from `hugmesh-commons`** (extracted from the `hugmesh-gateway` code, so authorities are identical across the platform). |
| **Tenancy** | Multi-brand / multi-tenant. The brand a token belongs to is keyed on the **cryptographically-validated issuer** (one Casdoor per brand → distinct `iss`) → a single `DOMAIN_<x>` authority, never a user-settable claim. See *Multi-tenancy (domain scoping)*. |
| **Upstream callers** | the Angular host shells (manifest + capabilities + vanity), the `hugmesh-remote-fragment` sync fleet (bundle fetch), the registration mint paths / actions / user-bff / admin-bff (username check, bundle upload, vanity publish), mod-bff / admin-bff (moderation, findings, `overrides/clear-source`). |
| **Downstream** | PostgreSQL (R2DBC, all runtime reads/writes; JDBC only for Liquibase migrations), an optional best-effort Cassandra manifest cache, and the filesystem/S3 bundle store. |

This service is the **source of truth, read and write, for "what UI modules exist,
which are serveable, and to whom"**. The rest of the platform (gateway routing,
host bootstrap, the remote-fragment static fleet) is downstream of its manifest.

```mermaid
flowchart TB
    subgraph Callers["Upstream callers"]
        HostShell["Angular host shells\n(manifest / capabilities / vanity)"]
        RemoteFragment["hugmesh-remote-fragment\nsync fleet (bundle fetch)"]
        RegMint["Registration mint paths\nuser-bff / actions\n(username check, bundle upload)"]
        ModAdmin["mod-bff / admin-bff\n(moderation + kill-switch)"]
    end

    Gateway["fe-gateway\n(validates JWT, swaps bff_ → Casdoor JWT)"]

    FedAPI["hugmesh-federation-api\n(this service)"]

    subgraph Downstream["Downstream"]
        PG["PostgreSQL\n(R2DBC runtime + JDBC Liquibase)"]
        Cassandra["Cassandra\n(optional manifest cache)"]
        BundleStore["Bundle store\n(filesystem or S3/MinIO)"]
    end

    Callers --> Gateway --> FedAPI
    FedAPI --> PG
    FedAPI --> Cassandra
    FedAPI --> BundleStore
```

## Stack

- Spring Boot **4.0.7** / Spring Cloud **2025.1.2** (Spring Framework 7 / Spring
  Security 7 / Jackson 3), Java **25 LTS**, reactive **WebFlux** (no blocking).
- **R2DBC** (r2dbc-postgresql) for ALL runtime reads/writes. JDBC is used **only**
  by Liquibase for schema migrations.
- **Casdoor** JWT OAuth2 resource-server. The authority converter (`CasdoorAuthorities`),
  the issuer→domain `DomainRegistry`, the `Roles`/`PrincipalDomain` helpers and the
  config-gated multi-issuer `TenancyResourceServerConfig` come from the shared
  **`net.hugmesh:hugmesh-commons`** library (see *Shared commons library*).
- **springdoc-openapi-starter-webflux-ui**: spec at `/v3/api-docs`, UI at
  `/swagger-ui.html` (profile-split gating, see *Security*). The published spec is
  pinned to **OpenAPI 3.0** (`springdoc.api-docs.version=openapi_3_0`) because springdoc
  3.x defaults to 3.1.0, which the Angular UIs' ng-openapi-gen cannot parse.
- **Resilience4j** circuit breakers on the direct-write profile-ban path.
- **ICU4j** + **commons-text** for the confusable-username skeleton computation.
- **Cassandra-reactive** driver for a best-effort manifest write-through cache
  (disabled by default; degrades gracefully when absent).
- Optional **server-side mTLS** (TLSv1.3, client-cert-required) for API↔API calls.
- GraalVM **native** profile + AOT hints. **GitLab CI** (`.gitlab-ci.yml`) plus two
  GitHub Actions workflows: the test suite on pull requests (`.github/workflows/ci.yml`,
  see *GitHub CI*) and the release (`.github/workflows/release.yml`, see *Releases*).

## Shared commons library (`hugmesh-parent` + `hugmesh-commons`)

This service was the **first adopter** of the org's shared Maven artifacts. Two
de-duplication moves:

1. **Parent POM →** `net.hugmesh:hugmesh-parent:2.10.0-beta.1` (itself a child of
   `spring-boot-starter-parent:4.0.7`, so the Spring Boot dependency/plugin
   management is inherited transitively). The parent consolidates the reactive-BFF
   `<dependencies>` (webflux/actuator/security/oauth2-resource-server/validation,
   R2DBC + Liquibase + JDBC, springdoc, the full test stack) and the
   `dependencyManagement` for `hugmesh-commons`, the AWS SDK BOM, resilience4j and
   springdoc. Only the **federation-specific** deps stay in this POM: `icu4j`,
   `commons-text`, `data-cassandra-reactive`, the AWS `s3` client, and the
   (now-version-managed) resilience4j artifacts.

2. **Shared security/tenancy/web →** `net.hugmesh:hugmesh-commons:2.3.0-beta.1`.
   The local copies of `security.{Roles,DomainRegistry,DomainScope}` and
   `config.{CasdoorAuthorities,TenancyResourceServerConfig}` were **deleted** and
   replaced by:
   - `commons.security.Roles`. Its `Set<String>`/names overloads are
     `isSuperadminNames(...)` / `domainOfNames(...)`; `isSuperadmin` /
     `domainOf` take `Collection<? extends GrantedAuthority>`.
   - `commons.security.DomainRegistry` (same `knownDomains`/`isKnownDomain`/
     `trustedIssuers`/`isMultiIssuer` API).
   - `commons.security.PrincipalDomain`, the replacement for the old
     instance-based `DomainScope`: `of(String)` → `forDomain(String)`,
     `superadmin()` → `superadminFor(String)`, the instance `isSuperadmin()` →
     `superadmin()`; `resolve(jwt,reg)` / `NO_DOMAIN` / `domain()` kept.
   - `commons.security.CasdoorAuthorities` (now `public`, methods `public static`;
     `MfaConfig` is a `public record`).
   - `commons.config.TenancyResourceServerConfig`.

   **Stays per-repo:** this repo's `config.SecurityConfig` (route matchers +
   CSRF/cookie/header policy) and the test `config.SecuritySliceSupport`.

   **Two consumer-wiring steps** (the recipe for the fan-out):
   - `config.CommonsSecurityConfig` `@Import`s the commons `DomainRegistry` +
     `TenancyResourceServerConfig` beans, because the `@SpringBootApplication`
     component-scan over `net.hugmesh.federation` does **not** cover the
     `net.hugmesh.commons.*` packages. (`@Import` preserves
     `TenancyResourceServerConfig`'s `@ConditionalOnExpression` gate.)
   - `CapabilityController` maps an **anonymous** (`jwt == null`) public read to the
     explicit `"default"` domain, because `PrincipalDomain.resolve(null, reg)`
     deliberately fails closed to the `NO_DOMAIN` sentinel (a commons hardening over
     the old `DomainScope.resolve(null)` → `"default"` fall-through).

### Resolving the private `hugmesh-commons` artifact

`hugmesh-commons` is **not** on Maven Central. It lives in the org GitLab Maven
Package Registry, and in GitHub Packages for the release workflow. Three resolution
paths, **no secrets in git**:

- **Local dev:** `hugmesh-parent` + `hugmesh-commons` are `mvn install`ed into
  `~/.m2`, so a plain `./mvnw test` resolves them locally and never touches the
  remote.
- **CI / Docker:** the committed [`settings.xml`](settings.xml) declares the
  `gitlab-maven` group registry, authenticated by the GitLab `CI_JOB_TOKEN`
  (`${env.CI_JOB_TOKEN}`, injected by GitLab, never committed). The
  [`Dockerfile`](Dockerfile) multi-stage build runs
  `./mvnw -s settings.xml package` with the token mounted as a **BuildKit secret**
  (`--mount=type=secret`, so it never lands in an image layer); `.gitlab-ci.yml`
  passes `--secret id=ci_job_token,env=CI_JOB_TOKEN` plus the `CI_API_V4_URL` /
  `GITLAB_GROUP_ID` build-args.
- **GitHub release workflow:** when the BuildKit secret `packages_read_token` is
  mounted, the Dockerfile builds with `.github/maven-ci-settings.xml` against GitHub
  Packages (`maven.pkg.github.com/hugmesh/*`) instead of `settings.xml`. The workflow
  passes the repository secret `PACKAGES_READ_TOKEN` (a classic token with
  `read:packages`; the automatic `GITHUB_TOKEN` cannot read another repository's
  packages) and fails a preflight, by name, if `hugmesh-build-config`, `hugmesh-parent`,
  `hugmesh-commons` or `hugmesh-auth-core` is not readable.

### Security CI (GitLab) ✅ shipped

`.gitlab-ci.yml` runs the platform **continuous-OWASP pen-test** stages plus a
test-gated build (`stages: [security, dast, pentest, test, build]`):

- **`test:mvn`** runs the JUnit suite (`./mvnw -B -s settings.xml test`,
  including the full-context `@SpringBootTest`s against a **real Postgres** via
  Testcontainers/`docker:dind`) on the default branch and every merge request,
  and publishes a JUnit report. `build:image` runs only after it. This stage is
  **not** advisory: a failing test blocks the image build.
- `pentest:sca` / `pentest:dast` `extends:` the **org-wide**
  pen-test template `include`d from `hugmesh-generator`
  (`/tests/pentest/ci/pentest-stage.gitlab-ci.yml`): **OWASP Dependency-Check SCA**,
  the authenticated **ZAP DAST** harness (with the custom escalation/DoS probes)
  and **nuclei**. They replace the earlier inline `dependency-check` /
  `zap-api-scan` jobs, so there is one scan path.
- The pen-test stage is **advisory** (`allow_failure: true`). It reports, never
  gates `build:image`, and runs on the default branch and merge requests.
- It is a dev/CI-pipeline control, not a deployed CronJob or a runtime/UI trigger.

### GitHub CI

`.github/workflows/ci.yml` runs `./mvnw -B -s .github/maven-ci-settings.xml verify -DskipITs`
on every pull request and on a push to `main` or `release/X.Y`, on a GitHub-hosted
runner with Temurin 25 and Docker for the Testcontainers suites. It exists because
`release.yml` builds the image with `-DskipTests`: before it, nothing on GitHub ran
the suite, and the 0.4.0-beta.2 release went green on a commit whose
`ReadmeFactsGuardTest` was red. It reads the `net.hugmesh` libraries from GitHub
Packages with the `PACKAGES_READ_TOKEN` secret, so a pull request from a fork (which
gets no secrets) stops at the secret check and says why.

`CiSuiteWorkflowGuardTest` parses the workflow as YAML and pins it: the two triggers
with no filter, the one job on a hosted runner, every step up to and including the
suite command, and the absence of anything that can skip or soften the suite (an `if`,
`continue-on-error`, a matrix, `env`, `defaults`, `shell`). Change `ci.yml` and that
test together. The test runs only where the suite runs: a pull request that switches
the suite off in `ci.yml` is not red on GitHub, so run `./mvnw test` on such a change.

## Endpoints (the public surface)

All paths are under `/api/federation`. Role gates are enforced both in
`SecurityConfig` (path rules, defence-in-depth) and by `@PreAuthorize` on the
controllers. `SUPERADMIN` is the cross-domain infra role and reaches every
privileged surface in every brand.

| Endpoint | Method | Auth | Purpose |
|---|---|---|---|
| `/manifest` | GET | authenticated | Runtime manifest: enabled + circuit-closed + visibility-permitted + **domain-scoped** remotes, `{generatedAt, remotes[]}`. Visibility/role/domain filtered **in code**; Cassandra write-through cached (public-safe view only, keyed per-domain — see *The manifest read path*). |
| `/capabilities` | GET | **public (no JWT)** | **Public install-state projection** — `{slug, installed, mountAt, requiresRole}` per registered non-fragment module in the caller's domain (anonymous: `default`; SUPERADMIN: all brands). The list a logged-out / non-admin host reads to grey-out optional services. Narrow (no internal locator/detail); vanity `profile-*` fragments are never listed. |
| `/vanity/{username}` | GET | **public (no JWT)** | **Vanity-subdomain resolve.** Returns the user's PUBLIC profile-fragment descriptor (`remoteEntryUrl`, `contentHash`, `/_fragments/<slug>/<hash>/` path) iff a `slug=profile-<username>`, `kind=fragment`, `visibility=public`, enabled, circuit-closed, **non-suspended** module exists; else **404**. Never returns internal fragments. |
| `/vanity` (+ `Host:` header) | GET | **public (no JWT)** | Same resolve, but the username is the **first DNS label** of the `Host` header (`alice.<domain>` → `alice`) so the gateway can forward the vanity host verbatim. |
| `/vanity/{username}` | PUT | authenticated (owner-or-admin) | **Self-publish.** Upserts the caller's `profile-<username>` fragment (`visibility=public, enabled=true`) FROM their own already-uploaded `PUT /bundles/profile-<username>` bundle — `remoteEntryUrl`/`contentHash` are always derived server-side, never accepted from the request. 404 if no bundle is uploaded yet; 403 if `username` != the caller's vanity label (the token's `preferred_username` claim, else `name`; never the JWT subject; a token with neither is 403) and the caller is not ROLE_ADMIN/SUPERADMIN; 400 if `username` is reserved/confusable; 409 if an admin kill-switch unpublished the row. |
| `/vanity/{username}` | DELETE | authenticated (owner-or-admin) | **Self-unpublish.** Flips the caller's fragment to `visibility=internal, enabled=false` (never deletes the row). Idempotent — a no-op if never published. |
| `/username/{candidate}/availability` | GET | **ROLE_SERVICE / ADMIN (INTERNAL)** | Registration gate: collision / reserved / confusable check. An enumeration oracle (`matchedWith` names the colliding label) — **never public**. |
| `/username/check` | POST | ROLE_SERVICE / ADMIN | Same check by request body. |
| `/username/{candidate}/confusables` | GET | ROLE_ADMIN | Admin debug: the computed skeleton (+ any reserved match), no DB scan. |
| `/modules` | GET/POST | ROLE_ADMIN | Registry CRUD (list / create), domain-scoped. |
| `/modules/{slug}` | GET/PUT/DELETE | ROLE_ADMIN | Registry CRUD (get / update / delete), domain-scoped. |
| `/admin/modules` | GET/POST | **ROLE_SUPERADMIN only** | **Create-and-federate wizard control plane** (admin-bff's Service Store calls it). GET = the FULL registry state — every brand, **including disabled / circuit-open / internal rows** (the view the manifest deliberately hides). POST = idempotent **upsert-by-slug** (create defaults: `kind=remote-shell`, `visibility=internal`, `enabled=false`, `domain='default'`; a refresh never touches `slug`/`domain`/`circuit_state`, and an OMITTED `enabled` leaves the flag unchanged). Write guards: `profile-*` slugs 400 (vanity territory), `remoteEntryUrl` must be absolute http(s), `metadata` must be a JSON object with well-shaped `mountAt`/`requiresRole`. A per-brand ADMIN is **403** here. |
| `/admin/modules/{slug}` | DELETE | **ROLE_SUPERADMIN only** | **Soft-disable** (`enabled=false`, 204): reversible registry off-switch — the row stays for inspection + a later re-enabling upsert; `visibility`/`circuit_state` untouched; 404 when absent. Never a hard delete (that stays on `DELETE /modules/{slug}`). |
| `/bundles/{slug}` | PUT | authenticated (owner) | Upload a module bundle (content-hash versioned). |
| `/bundles/{slug}` | DELETE | authenticated (owner) | Delete my bundle. |
| `/bundles/mine` `…/slug/{slug}` `…/{hash}` | GET | authenticated | List bundles by owner / slug / content-hash. |
| `/bundles/slug/{slug}/body` | GET | authenticated (owner) | Read my card body (the entry file) by slug. |
| `/bundles/{hash}/files/{*path}` | GET | authenticated | **FETCH a bundle file by content-hash** — the remote-fragment SYNC read. |
| `/moderation` | GET/POST | ROLE_MOD / ADMIN | Recommend / list moderation requests, domain-scoped. |
| `/moderation/recommend-instance-block` | POST | ROLE_MATRIX / MASTODON | **Self-service** instance-block filing — the USER→MOD→ADMIN chain's first hop for a plain platform participant (not mod/admin). `kind` is hardcoded server-side to `instance-block`; grants no list/refer/decide capability. |
| `/moderation/instance-blocks` | GET | ROLE_SERVICE / ADMIN | **Internal** read for the tuwunel apply job (hugmesh-generator#564): the servers whose block is in force. Per server the latest approved `instance-block` or `instance-unblock` decides; every brand counts (one homeserver). |
| `/moderation/{id}/refer` | POST | ROLE_MOD / ADMIN | Refer a request up to admins. |
| `/moderation/{id}/decide` | POST | ROLE_ADMIN | Approve / deny. An approved `user-removal` auto-applies as an active `scope=user` override (see *Account-states profile-ban*); an approved `instance-block` or `instance-unblock` stays decision-only here; the tuwunel apply job reads it through `/moderation/instance-blocks`. |
| `/overrides` | GET/POST | ROLE_ADMIN | Kill-switch: list / apply (`circuit-break` \| `unpublish` \| `remove`), domain-scoped. |
| `/overrides/{slug}/rearm` | POST | ROLE_ADMIN | Recover a circuit-broken module (per-slug). |
| `/overrides/clear` | POST | ROLE_ADMIN | Rearm an active scope override (`{scope,target}`; stamps `cleared_at`). |
| `/overrides/clear-source` | POST | ROLE_ADMIN / SUPERADMIN | Lift/expire a suspension by source tag: stamps `cleared_at` on **only** the `federation_override` rows whose `reason` equals the supplied `source` — so an expiring access-suspension never rearms an unrelated manual scope override (`OverrideController.clearSource` → `OverrideService.clearScopeBySource`). |
| `/findings` | POST | authenticated | File a system moderation finding about the caller's **own** content (`subject` = JWT subject, never a body field; `reporter` always `@system`). See *System findings*. |
| `/findings` | GET | ROLE_MOD / ADMIN | List findings in the caller's domain (SUPERADMIN: all domains); optional `?status=held\|dismissed\|actioned`. |
| `/findings/{id}/resolve` | POST | ROLE_MOD / ADMIN | Resolve a held finding (`?actioned=true` actions it, `false` dismisses it); cross-domain id → 404. |
| `/findings/resolved` | GET | ROLE_SERVICE / ADMIN (INTERNAL) | Cursor-paged read of resolved findings (`id > sinceId`, `subjectRef` present) on a `surface`, for the moderation → activation reconciler poll. SERVICE/SUPERADMIN read cross-domain; a per-domain ADMIN stays pinned to its own brand. |

## The manifest read path (the keystone)

`ManifestService.render(authorities, scope)` comes from the reference
federation engine's `FederationController.manifest()` (`findAllByEnabledTrue → DTO
→ {generatedAt, remotes}`), extended with filters applied per request so the
**same DB rows serve every audience**:

1. **enabled**: DB-side; an `unpublish` override flips `enabled=false`.
2. **circuit-state**: only `circuit_state='closed'` rows ship; a `circuit-break`
   override flips it to `open`, dropping the remote from the manifest **without a
   redeploy** (the kill-switch).
3. **visibility / role**: `public` remotes go to everyone; `internal` remotes only
   to `ROLE_ADMIN` / `ROLE_INTERNAL` (and `SUPERADMIN`) callers, against the JWT
   authorities.
4. **domain**: the module and active-scope-override finders are **pinned to the
   caller's `DOMAIN_<x>`**, so a brand-X principal's manifest lists only brand-X
   remotes. `SUPERADMIN` runs the un-pinned finders (all brands). See
   *Multi-tenancy*.
5. **active scope overrides**: a `scope=all|user|role` `federation_override`
   that has not been rearmed (`cleared_at IS NULL`) is applied across the whole
   (domain-scoped) catalogue at render time. It is loaded once per render and applied in
   code (`isSuppressedByScope`):
   - `scope=all`: global kill. Every module drops until rearmed.
   - `scope=user` (target = the owner): drops modules with `owner_user_id =
     target` (system NULL-owner modules untouched).
   - `scope=role` (target = a role name): drops modules whose **declared**
     `metadata.requiresRole` (case-insensitive) equals the target role. This is a
     *content-declared* cut, not an owner-holds-role or per-caller-audience cut
     (see *Deferred / stubbed*).

   Rearm with `POST /overrides/clear` `{scope,target}` (stamps `cleared_at`).
   Per-module-slug overrides mutate `circuit_state` / `enabled` at apply time and
   are dropped by the enabled+circuit DB finder, so they are **not** in the active
   scope set.

```mermaid
flowchart TB
    A["Incoming request\n(JWT authorities + domain)"] --> B["1. DB query\nenabled=true AND circuit_state='closed'\nAND domain = caller's DOMAIN_x"]
    B --> C["2. Visibility filter\npublic → all callers\ninternal → ADMIN / INTERNAL / SUPERADMIN only"]
    C --> D["3. Active scope overrides\n(cleared_at IS NULL)\nscope=all / user / role"]
    D --> E["Rendered manifest\n{generatedAt, remotes[]}"]
    E --> F{"Cassandra cache\navailable?"}
    F -- "yes (public-safe view only)" --> G["Write-through cache\n(keyed by caller's own domain, no internal rows)"]
    F -- "no / miss / failure" --> H["Serve from Postgres directly"]
    G --> H
```

The rendered manifest is cached best-effort (write-through), but **only the
public-safe view, and only under the render's own domain's cache key**.
No internal rows and no superadmin cross-domain superset are ever cached, under
any key. A cache poller without a token never sees internal remotes, and a
brand-B poller is never served brand-A's cached body (see
`ManifestService`'s `cacheIfPublicSafe`). A cache miss or failure always renders
from Postgres.

## Public capabilities (greying-out optional services)

`GET /api/federation/capabilities` is the **public sibling** of the manifest. The
manifest is `authenticated()` and visibility-filtered, so a logged-out host could
never learn that an internal-visibility optional service (e.g. forum /
mastodon / matrix) exists, and could not grey it out. The capabilities projection is
`permitAll`, lists every non-fragment registry row **in the caller's domain** (not just the serveable
ones; an anonymous caller gets the `default` domain, SUPERADMIN gets all brands), and returns a deliberately narrow, public-safe `CapabilityDto`
(`slug + installed + mountAt + requiresRole` only; no `remoteEntryUrl`,
`contentHash`, `ownerUserId`, `visibility` or raw `metadata`).

- `installed=true` ⇔ the row exists AND is enabled AND circuit-closed (serveable
  right now). The host greys a registered-but-disabled / circuit-broken service
  out **by state**.
- A never-registered optional service is **absent** from the list. The host greys
  it out **by absence**.

**Seeded-but-inert optional services.** Several modules are seeded deliberately
hidden/disabled so they appear greyed/absent until a superadmin enables them
per-domain: **owncast**, **tube** and **character-forge** are seeded `enabled=false` +
`visibility='internal'` (GPU-gated live-streaming / YouTube-archiver / 3D character
creator), and **wiki** is seeded `visibility='internal'` (enabled, but hidden from
non-admin manifest callers; the wiki BFF and UI are shipped). The
capabilities projection therefore reports `installed=false` for owncast, tube and
character-forge until a superadmin enables them. Wiki reports `installed=true`, but the
manifest hides it from callers without `ROLE_ADMIN` / `ROLE_INTERNAL` / `SUPERADMIN`.

The endpoint is GET-only, with the domain cut enforced in the query, and `kind='fragment'` rows
(the `profile-<username>` vanity slugs) excluded, so it cannot be used to enumerate
other brands' services or usernames. It is never cached, so install-state changes show
at once. The manifest and override read paths are untouched.

## Vanity subdomains (`<username>.<domain>`)

A user can serve their PUBLIC profile at `https://<username>.hugmesh.net`.
The federation API owns the **resolve** step.

```mermaid
sequenceDiagram
    participant Browser
    participant DNS as Wildcard DNS *.<domain>
    participant Ingress as fe-gateway ingress
    participant GW as fe-gateway
    participant FedAPI as federation-api
    participant DB as PostgreSQL

    Browser->>DNS: GET https://alice.<domain>/
    DNS->>Ingress: (wildcard match)
    Ingress->>GW: Host: alice.<domain>
    Note over GW: The Host=*.<domain> route is declared after the apex/path<br/>routes and before the catch-all. Reserved service hosts<br/>(id. api. matrix. mastodon. scale. headscale.) are fronted by<br/>the be-gateway ingress and never reach this gateway.<br/>The full reserved set is ReservedNames.RESERVED_LABELS.
    GW->>FedAPI: GET /api/federation/vanity<br/>(SetPath, direct hop, Host: alice.<domain>)
    FedAPI->>FedAPI: Extract first DNS label → "alice"
    FedAPI->>DB: SELECT WHERE slug='profile-alice'<br/>AND kind='fragment' AND visibility='public'<br/>AND enabled AND circuit_state='closed'
    DB-->>FedAPI: row (or empty)
    alt fragment found
        FedAPI-->>GW: VanityProfileDto<br/>{ remoteEntryUrl, contentHash,<br/>/_fragments/profile-alice/<hash>/ }
        GW-->>Browser: render fragment (remote-fragment serves bytes)
    else not found / suspended / disabled
        FedAPI-->>GW: 404
    end
```

**username ↔ fragment association.** A user's public
profile is ONE `federation_modules` row:

| column | value | why |
|---|---|---|
| `slug` | `profile-<username>` | deterministic from the username → resolve is a single **unique-slug** lookup, no extra mapping table (`slug` is already UNIQUE + indexed). |
| `kind` | `fragment` | served by the remote-fragment sync-and-serve-static fleet, exactly like every other fragment bundle. |
| `owner_user_id` | `<username>` | the `scope=user` kill-switch / access-suspension ban keys on this field (NOT the Casdoor sub), so it covers a user's vanity profile + manifest modules with **no new wiring**. |
| `visibility` | `public` | **the gate** — only `public` fragments are resolvable at a vanity host. |

**Why it is safe to expose without a JWT.** The vanity endpoint is `permitAll`
because it IS the public profile. The finder filters
`visibility='public'` + `enabled` + `circuit_state='closed'` **in the query**, and
`VanityService` re-asserts the public-fragment invariant **in code**. An internal /
disabled / kill-switched / suspended / missing fragment yields an empty `Mono`,
which the controller maps to **404**. No path leads to an
internal row, and a GET can never mutate.

**Username extraction.** `GET /vanity/{username}` takes it explicitly. `GET
/vanity` takes the FIRST DNS LABEL of the `Host` header (`firstLabel`: strips
`:port`, lower-cases, requires ≥3 labels so the apex returns no username). The
controller then runs a **two-stage reserved-label defence** (`VanityController`;
the gateway route order already prevents most of these):

- **exact reserved label**: `ReservedNames.RESERVED_LABELS` (the source of truth,
  the UNION of the deployed gateway route prefixes and reserved
  subdomains) hard-**404**s the label. The set includes `id api matrix mastodon pleroma forum wiki owncast tube
  scale headscale www admin apidocs mod user login oauth games play wasm` and the
  defensive web names (`actuator metrics health root static assets …`).
- **confusable-of-reserved**: `UsernameSkeletonService.isReservedSkeleton(label)`
  hard-404s a label whose ICU4j look-alike **skeleton** matches a reserved label
  (e.g. `4dmin`, `v4ult`), via an O(1) precomputed reserved-skeleton membership
  check (NO DB hit), so a confusable that slipped past the exact set still 404s.

**Serving.** The resolved `VanityProfileDto.fragmentPath`
(`/_fragments/profile-<username>/<contentHash>/`) is served by the existing
`hugmesh-remote-fragment` fleet: its sidecar polls `GET /manifest`, filters
`kind=='fragment'`, and mirrors the bytes; nginx serves them; the fe-gateway routes
`/_fragments/**`. A profile fragment is therefore synced only once the publish path
creates its registry row. The vanity HOST page is a `hugmesh.net` front-end concern,
out of scope here.

**Gateway allowlist.** The `hugmesh-gateway` `SecurityConfig` ends every chain with
`anyExchange().authenticated()`. It now permits anonymous `GET`
on `/api/federation/vanity`, `/api/federation/vanity/**` and
`/api/federation/capabilities` on the fe tier (`FE_SHELL_PUBLIC_GET_PATHS`), and
`CanonicalSeed` seeds the matching `PUBLIC` route-access rows.

## Account-states profile-ban (read/write path)

A USER's public profile is banned through a `scope=user` row in `federation_override`.
The row is read by the **read** path (vanity / manifest) and written by a direct
**write** path on `OverrideService`:

```mermaid
sequenceDiagram
    participant Caller as ModerationService.decide<br/>(in-process)
    participant FedAPI as federation-api
    participant DB as PostgreSQL (federation_override)
    participant Cache as ManifestCache
    participant AdminBff as admin-bff

    Caller->>FedAPI: applyUserScope(ownerUsername, action, setBy, source)
    FedAPI->>DB: INSERT scope='user', target=ownerUsername,\nreason=source
    Note over DB: Row exists even if user never published.\nDrops all owned modules from manifest render\nand blocks vanity resolve.
    FedAPI->>Cache: invalidate(domain) — evict this brand's cached manifest

    Note over FedAPI,Cache: On every subsequent request:
    FedAPI->>DB: findByScopeAndTargetAndClearedAtIsNull('user', owner)
    DB-->>FedAPI: active override row found
    FedAPI-->>FedAPI: return empty Mono → 404\n(even if fragment is public + enabled + circuit-closed)

    AdminBff->>FedAPI: POST /api/federation/overrides/clear-source {source}
    FedAPI->>DB: UPDATE cleared_at = now()\nWHERE reason = source (only this source's rows)
    Note over DB: A different manual scope=user kill\n(NULL or different reason) is not touched.
```

- **`OverrideService.applyUserScope(ownerUsername, action, setBy, source)`** writes
  a `scope='user'` `federation_override` row **directly via the repository**: no
  module lookup, **no existing-module requirement**. The durable row exists
  whether or not the user ever published, drops every owned module from the
  manifest render, and blocks the vanity read. It is a Java method with **no HTTP
  endpoint**; the one caller in this repo is `ModerationService.decide`, which tags
  the row `reason='moderation_request:<id>'` when an admin approves a `user-removal`.
  Nothing writes the apply half over HTTP today: no code in admin-bff, mod-bff or
  user-bff calls an endpoint that creates a `scope=user` row without a module lookup
  (user-bff's `self-silence/hide-profile` call targets an endpoint this service does
  not have). admin-bff expects rows tagged `reason='access_suspension:<id>'` and clears
  them, but nothing in this repo writes that tag.
- **`VanityService.resolve()`** also consults
  `findByScopeAndTargetAndClearedAtIsNull('user', owner)` on the resolved
  fragment's `owner_user_id` and returns empty, so the answer is **404 even for a public + enabled
  + circuit-closed fragment** when the owner is suspended. Identity is pinned on
  **`owner_user_id`**, NOT the Casdoor sub.
- **`ManifestCache.invalidate(domain)`** is called on every `scope=user` mutation, so a
  just-banned profile is never served from a stale cached manifest.
- **`OverrideService.clearScopeBySource(source)`** (lifting or expiring a suspension)
  stamps `cleared_at` on **only** the rows whose `reason` equals that source, so
  an expiring suspension never rearms an unrelated manual `scope=user` kill (which
  carries a NULL / different `reason`). Over HTTP this is
  `POST /api/federation/overrides/clear-source`; admin-bff's
  `FederationOverrideClearClient` calls it at expiry, gated by
  `federation-api.override-clear.enabled` (default `false`).
- Both direct-repo writes are wrapped in `@CircuitBreaker(name="federationOverride")`
  (fail-fast). The durable row is the source of truth, so the read path converges
  once it lands.

The ban suppresses the profile; it does not gate a create path.
A user may self-publish through `PUT /vanity/{username}` (see *Endpoints*), so a ban
written before or after a publish suppresses the profile either way.
The homeserver (akkoma/tuwunel) and the access-suspension table + reconcile loop
live in their own repos (generator / admin-bff / mod-bff).

## Username availability + confusable check (INTERNAL)

`/api/federation/username/**` is the registry-owned **look-alike gate** the
registration mint paths (Casdoor pre-signup webhook, OAuth handle mint, actions /
user-bff / admin-bff) call before granting a username. Every response is an
**enumeration oracle** (`matchedWith` names the colliding username / reserved
label), so the whole controller is gated to an internal service credential
(`ROLE_SERVICE`, or `ROLE_ADMIN`), never the SPA or public surface.

- Collision is checked three ways: exact DB match, a reserved label (the
  `017`/`021` reserved-profile-slug CHECK + the reserved-username list), and a
  **confusable** match against the `username_skeleton` cache (an ICU4j-computed
  look-alike skeleton; changeset `020`). The skeleton is a *recomputable*
  NON-unique index, NOT a unique identity. The `slug` UNIQUE and the `017` reserved
  CHECK stay the real exact-username backstop.
- `self` excludes the caller's OWN existing username by **exact** username only (a
  different-but-confusable owner stays flagged).
- `override=confusable` (ROLE_ADMIN only) flips an `exact`/`confusable` verdict to
  available and writes an AUDIT line. It NEVER overrides `reserved` or a hard
  reject.

## System findings (automated edge-AI moderation queue)

`POST /api/federation/findings` + `GET /api/federation/findings` +
`POST /api/federation/findings/{id}/resolve` + `GET /api/federation/findings/resolved`
are a queue for **automated** moderation findings. It is a separate surface from
`ModerationController`'s **human** recommend/refer/decide workflow.

- **Producer.** The pre-publish edge-AI vision-moderation gate (`user-bff` →
  `POST /v1/analyze/content/moderate`) FILES a finding here when a check comes
  back `flag`/`reject`. `reporter` is always `@system`. `subject` (the content
  owner) is the producer's authenticated JWT subject, **never** a request body
  field, so a caller can only ever file about their own content.
- **Row shape** (`system_findings`, changesets `036`/`037`): `surface`
  (`profile-avatar`, ...), `disposition` (`flagged` queued | `rejected` blocked at
  upload), `classification`/`confidence`/`policyHit`/`perceptualHash` (the edge-AI
  verdict), an optional `subjectRef` (a producer-opaque back-reference to the
  exact source row, e.g. a character-part/sticker id, for part-activation
  correlation; NULL for the surface-level avatar/profile path), `status`
  (`held` → `dismissed` | `actioned`), and the usual `domain` multi-tenancy column.
- **Consumers.** `ROLE_MOD`/`ADMIN`/`SUPERADMIN` list and resolve findings in their
  own domain (SUPERADMIN spans all brands). `GET /findings/resolved` is a
  separate, **internal** (`ROLE_SERVICE`/`ADMIN`/`SUPERADMIN`) cursor-paged read
  (`id > sinceId`, `id`-ASC watermark, page size capped at 500) for the admin-bff
  moderation → activation reconciler. A `ROLE_SERVICE` or `SUPERADMIN` caller
  reads cross-domain (it must close the activation loop for every brand); a
  per-domain `ROLE_ADMIN` stays pinned to its own brand.
- **Relationship to `ModerationController`.** The two workflows are independent
  and do not write each other's tables: a system finding never becomes a
  `moderation_requests` row automatically, and resolving a finding never touches
  `federation_override`. Both are DOMAIN-scoped from the validated JWT issuer via
  `PrincipalDomain.resolve`.

See `SystemFindingService`, `SystemFindingController`, `SystemFindingRepositoryTest`,
`SystemFindingResolvedEndpointTest`.

## Multi-tenancy (domain scoping)

> Status: **✅ shipped on `main`** (changeset `026` + the per-request domain-scope
> service-layer cut, first this repo's own `DomainScope` (PR #14
> `feat/domain-foundation`), later migrated to the shared commons artifact as
> `commons.security.PrincipalDomain`; see *Shared commons library*). The
> capability/vanity public projections and the owner==JWT-subject bundle paths are
> untouched by it. This is the platform's multi-brand contract, enforced in code.

The platform is multi-brand / multi-tenant: one Casdoor per brand, so the token's
cryptographically-validated **issuer** (`iss`) is the trustworthy tenant
discriminator. Domain scoping is the gateway's code, now shared from `hugmesh-commons`, so this
service derives a token's brand **the same way the gateway does**:

```mermaid
flowchart TB
    JWT["Incoming JWT\n(already signature-validated by gateway)"] --> CA["CasdoorAuthorities converter"]
    CA --> R1["ROLE_USER floor"]
    CA --> R2["roles[] → ROLE_UPPER"]
    CA --> R3["permissions[] verbatim\n(EXCEPT entries starting with\nROLE_ or DOMAIN_ are dropped\n→ authority-injection defence)"]
    CA --> R4["isAdmin=true → ROLE_ADMIN\n(legacy claim)"]
    CA --> R5["iss → DomainRegistry\n→ exactly one DOMAIN_x"]

    R5 --> DR["DomainRegistry\niss→domain map\n(single-issuer: DOMAIN_default\nmulti-brand: app.tenancy.issuers CSV)"]
    DR -- "unknown iss" --> REJECT["401 (fail-closed)\nbefore any authority emitted"]
    DR -- "known iss" --> DS["PrincipalDomain (commons)\nper-request predicate"]

    DS -- "SUPERADMIN" --> ALL["No predicate → cross-domain\n(sees/mutates all brands)"]
    DS -- "normal principal" --> PIN["Pinned to issuer-derived domain\n(DB finders WHERE domain = DOMAIN_x)"]
    DS -- "unresolvable iss" --> ND["NO_DOMAIN sentinel\n(matches no row → fail-closed)"]
```

- **`CasdoorAuthorities`** (one converter for both the single-issuer and the
  multi-issuer decoder paths) emits: the `ROLE_USER` floor, `roles → ROLE_<UPPER>`,
  `permissions` verbatim **EXCEPT** any entry starting with a reserved prefix
  (`ROLE_` / `DOMAIN_`), which is **dropped** (authority-injection defence: a brand-X
  token carrying `permissions:["DOMAIN_brandy"]` or `permissions:["ROLE_SUPERADMIN"]`
  can never forge a tenant scope or super-role), legacy `isAdmin → ROLE_ADMIN`, and
  **exactly one** `DOMAIN_<x>` derived from the validated issuer via
  `DomainRegistry`.
- **`DomainRegistry`** maps `iss → domain` from
  `spring.security.oauth2.resourceserver.jwt.issuer-uri` (single-issuer →
  `DOMAIN_default`) and the optional `app.tenancy.issuers` CSV (`iss=domain,…`).
  Multi-brand mode is **fail-closed**: an issuer not in the map yields `null` and
  the multi-issuer decoder (`TenancyResourceServerConfig`, config-gated on a real
  `=`-bearing CSV) 401s an unknown `iss` before any authority is emitted.
- **`PrincipalDomain`** (`commons.security.PrincipalDomain`, resolved via
  `PrincipalDomain.resolve(jwt, domainRegistry)`; it replaced this repo's original local
  `DomainScope`, see *Shared commons library*) is the
  per-request domain predicate threaded into the services. `SUPERADMIN` → no
  predicate (cross-domain, sees and mutates all). A normal principal → pinned to
  their issuer-derived domain. An unresolvable issuer → `NO_DOMAIN` sentinel that
  **matches no row** (fail-closed, never silently cross-domain).
- **`Roles`** helpers (`isSuperadmin` / `isImageBuilder` / `domainOf`,
  fail-closed) answer who is SUPERADMIN, who may build images and which domain a
  token belongs to. The role hierarchy puts SUPERADMIN above ADMIN, MOD and USER;
  ADMIN and MOD are siblings. `ROLE_IMAGE_BUILDER` is orthogonal
  (mesh-workload image builds: a separate grant, not an admin default).
- Changeset **`026`** adds a NOT-NULL `domain` column (DEFAULT `'default'`) +
  domain index to the three tenant-owned tables (`federation_modules`,
  `federation_override`, `moderation_requests`). A row's domain is stamped from the
  **principal's domain at write time** (never a body value, never patchable); the
  domain-pinned finders enforce the cut in the QUERY. Changeset **`035`** extends
  the same column to `user_modules`, so the bundle-metadata reads
  are domain-pinned **in addition** to the owner cut (closing a cross-tenant
  metadata IDOR; see *Schema*). `username_skeleton` / vanity fragments remain
  owner-scoped only (keyed on `owner_user_id`, already a per-domain namespace).

**Backward-compatible.** With only a single issuer and no `app.tenancy.issuers`,
every token mints `DOMAIN_default`, every pre-existing/seed row defaults to
`domain='default'`, and behaviour is unchanged.

## Schema (Liquibase — `src/main/resources/db/changelog`)

- **`010` `federation_modules`**: the registry. Taken from the reference
  federation engine's `db/changelog/018`, extended with `owner_user_id`,
  `content_hash`, `visibility`, `circuit_state`.
- **`011` `user_modules`**: per-user bundle uploads (locator + content_hash +
  manifest_json + visibility + superseded_at). `016` adds `entry_file`.
- **`012` `moderation_requests`**: recommend / refer / decide workflow.
- **`013` `federation_override`**: kill-switch audit; scope triple
  (`all|role|user` + target). `014` adds `cleared_at` (a scope override is
  ACTIVE while `cleared_at IS NULL`). `019` adds `reason` (the
  access-suspension SOURCE tag, so `clearScopeBySource` clears only its own rows).
- **`015`**: vanity profile fragment **seed** (`profile-alice` public +
  `profile-bob` internal), reusing only existing `010` columns.
- **`017` / `021`**: reserved-profile-slug CHECK (a `profile-<reserved>` /
  `profile-forum` fragment is rejected; `021` re-issues `017` as a new changeSet).
- **`018`**: enum/domain CHECK constraints (DB parity for the API-enforced
  kind/visibility/circuit_state/scope/action/status vocabularies).
- **`020` `username_skeleton`**: confusable-skeleton cache (non-unique skeleton
  index + ICU version stamp).
- **`022`–`025`**: register the optional-service modules (phpBB **forum**,
  akkoma **mastodon**, tuwunel **matrix**, and the opt-in **games** service, which
  the generator deploys only when built with `--enable-games`) as
  federation modules (`kind='remote-shell'`, `visibility='internal'`, `enabled=true`,
  idempotent slug-absent seed-guard so install-state can appear / grey-out via the
  manifest + capabilities). The games row is seeded whether or not the service is
  deployed.
- **`026`**: multi-tenancy `domain` column + index on the three tenant-owned
  tables (see *Multi-tenancy*).
- **`027` / `028`**: reserve the `wiki` profile-slug, then register the **wiki**
  optional-service module (`slug='wiki'`, `mountAt /wiki`, `requiresRole 'wiki'`,
  **`visibility='internal'`**), hidden pending per-domain superadmin enablement. hugmesh-wiki-bff-api and hugmesh-wiki-ui are shipped.
- **`029`**: **COMPLETE the `federation_modules` seed** so the dynamic manifest is
  AUTHORITATIVE. It seeds the three static-manifest slugs that had no DB row: `mod`
  (`visibility='public'`, `requiresRole 'mod'`, `/mod`), `apidocs`
  (`visibility='internal'`, `requiresRole 'admin'`, `/admin/docs`) and `user`
  (`visibility='public'`, **no** `requiresRole`, `/user`). With
  login/admin/matrix/mastodon already seeded, the authenticated `/manifest` is now
  a **full superset of the host's static-union floor**.
- **`030` / `031`**: reserve the `owncast` profile-slug, then register **Owncast**
  (`slug='owncast'`, `mountAt /owncast`, `requiresRole 'owncast'`,
  **`enabled=false` + `visibility='internal'`**). Seeded INERT and DISABLED;
  GPU-gated, superadmin-enabled per-domain after verifying a GPU node.
- **`032` / `033`**: reserve the `tube` profile-slug, then register **Tube**
  (`slug='tube'`, `mountAt /tube`, `requiresRole 'tube'`, **`enabled=false` +
  `visibility='internal'`**). Seeded INERT and DISABLED; GPU-gated, superadmin-
  enabled per-domain (sibling of Owncast).
- **`034`**: partial-UNIQUE index `ux_user_modules_active_owner` on
  `(slug, owner_user_id)` over **active** (non-superseded) `user_modules` rows,
  enforcing **one active bundle per (slug, owner)** at the DB layer (Postgres
  partial-unique / H2-compat equivalent).
- **`035`**: multi-tenancy `domain` column (NOT-NULL, DEFAULT `'default'`) on
  `user_modules`, the same backward-compatible cut as `026`. It lets the bundle
  **metadata** reads (`GET /bundles/slug/{slug}`, `GET /bundles/{hash}`) be
  DOMAIN-pinned in addition to the owner cut, closing a cross-tenant metadata IDOR
  where a brand-X caller could enumerate another brand's bundle metadata. Stamped
  from the publishing principal's issuer-derived `DOMAIN_<x>` at write time
  (`BundleService.put`); SUPERADMIN un-pinned.
- **`036` `system_findings`**: the automated edge-AI moderation queue (see
  *System findings*): `reporter`/`subject`/`surface`/`disposition`/
  `classification`/`confidence`/`policy_hit`/`perceptual_hash`/`status`/
  `reviewer`/`ts`/`domain`, indexed on `status`, `domain`, `subject`.
- **`037`**: adds `system_findings.subject_ref` (see *System findings*)
  plus a composite `(surface, status)` index backing the reconcile query.
- **`038`**: register **Character Forge (3D)** (`slug='character-forge'`,
  `kind='remote-shell'`, `mountAt /character-forge`, `requiresRole ROLE_USER`,
  **`enabled=false` + `visibility='internal'`**). Seeded INERT; a DEFAULT-OFF
  optional service, flipped on when the operator installs the slug.
- **Seed hosts after the rebrand (PR #16).** Every module seed (`022`–`025`,
  `028`, `029`, `031`, `033`, `038`) now carries the `hugmesh-<slug>-ui` Service
  host directly, so a fresh database never holds the retired brand's host. Each
  edited changeSet is marked `<validCheckSum>ANY</validCheckSum>`, so a database
  that ran the original INSERT keeps starting cleanly (a RAN changeSet never
  re-executes, so its rows are repointed by `039` / `041` below).
- **`039`**: rebrand follow-up to `038`. It repoints the character-forge
  `remote_entry_url` from the sibling UI's pre-rebrand k8s Service short-name
  to **`hugmesh-character-forge-ui`** on a database seeded before the rebrand.
  The `UPDATE` matches the old host by **shape** (a ten-character brand prefix,
  spelled with single-character `LIKE` wildcards, so the changelog never names the
  retired brand), which makes it idempotent and keeps a superadmin override of a
  different shape untouched; on a fresh database it records `MARK_RAN`.
  `<rollback>` restores the old value. **Deploy ordering:** it must
  not reach a cluster ahead of the matching generator manifest rename
  (`specs/cluster/manifests/character-forge/`). The `character-forge` **slug** and the
  `/character-forge/**` + `/bff/character-forge/**` route prefixes are FROZEN; only
  the sibling service's brand prefix moved.
- **`040`**: register **Character Studio** (`slug='character-studio'`,
  `kind='remote-shell'`, `mountAt /character-studio`, `requiresRole ROLE_USER`,
  `visibility='internal'`, **`enabled=true`**, `remote_entry_url`
  `http://hugmesh-character-studio-ui:8080/remoteEntry.json`). Unlike `038` it is
  seeded enabled: the UI already served `remoteEntry.json` with no registry row, so
  the capabilities projection could not report it. Seeded after the rebrand, so no
  `UPDATE` covers it.
- **`041`**: the same shape-guarded rebrand `UPDATE` as `039`, ten changesets
  (`041-1`…`041-10`) for the `forum`, `mastodon`, `matrix`, `games`, `wiki`, `mod`,
  `apidocs`, `user`, `owncast` and `tube` rows. Each repoints `remote_entry_url`
  from the pre-rebrand Service host to the `hugmesh-*` one. Slugs, `mountAt`
  values and route prefixes stay frozen. Same deploy-ordering caveat as `039`.
  `RebrandRemoteEntryMigrationTest` pins both paths (fresh database: all eleven
  `MARK_RAN`; pre-rebrand rows: repointed, an override of another shape kept).
- **`042`**: `live_page_source` (hugmesh-generator#1603). Per `(domain, slug)`, which copy of
  a page shows when a static page (deployed by the repo/ArgoCD) and a live one share an
  address: `static` (the default, no row) or `live`. Chosen by a domain ADMIN from the web UI
  (`PUT`/`DELETE /api/federation/pages/source/{slug}`, own domain only).
- **`043`**: `live_page` and `live_page_history` (hugmesh-generator#1603). Pages a domain
  admin writes straight into the database, with no repository, token, folder or ArgoCD: the
  current revision per `(domain, slug)` plus every saved revision, restorable (a restore is a
  new revision). Served with module-contributed pages by the public
  `GET /api/federation/pages`, which filters every page by the visitor's audience on the
  server; authored pages win a clash with a module's page, at most 12 per domain. Written by
  ADMIN/SUPERADMIN under `/api/federation/pages/authored/**`.
- **`044`**: the multi-brand cut-over re-stamp (hugmesh-generator#344). Inert until
  `APP_TENANCY_ISSUERS` names exactly one brand on the trusted issuer; that boot moves every
  `domain='default'` row in `federation_modules`, `federation_override`,
  `moderation_requests`, `user_modules` and `system_findings` to the brand, in one
  transaction, before serving. Without it the brand's principals get an empty manifest.
  After the armed boot, pin `SPRING_LIQUIBASE_PARAMETERS_FEDERATION_RESTAMP_TARGET_DOMAIN`
  to the brand (it is part of the changeset checksum). Two things it does not cover: a
  module-registration changeset added after `044` inserts at the column default
  `'default'`, so on a cut-over cluster it must stamp the brand itself; and a SUPERADMIN
  write still stamps `'default'` (`ModuleRegistryService`), which a brand principal does
  not read. See the changelog header.
- **`045`**: `moderation_requests.kind` gains `instance-unblock` (hugmesh-generator#564):
  lifting a Matrix server block goes through the same request and decide steps as the
  block. The kind CHECK stays closed.
- **`047`**: `user_modules.manifest_json` becomes `text` on Postgres. The entity is a String with
  no JSONB codec, so the jsonb column rejected every card publish insert. H2 already has clob.
- **`046`**: registers the **Home and building** optional-service module (`slug='home'`,
  `mountAt /building`, `requiresRole 'home'`, `enabled=false`). `visibility='public'`,
  because an internal row reaches admins only and its users hold `ROLE_HOME`. It takes the
  domain the `forum` row has, so it also lands right on a cut-over cluster.
- **`048`**: registers the superadmin Service Catalog console
  (`superadmin-service-catalog`, `remote-shell`, internal, `ROLE_SUPERADMIN`, mounted at
  `/superadmin/service-catalog`) **disabled**: the console is opt-in per mesh
  (hugmesh-generator#1658), and the generator's switch turns the row on.
- **`049`**: `federation_modules.metadata` becomes `text` on Postgres, like `047` did for `user_modules`: the
  entity is a String with no JSONB codec, so the jsonb column rejected admin module saves. H2 already has clob.

### A note on the JSON columns (honest constraint — corrected)

Spring Data R2DBC ships no first-class JSONB Java type, so, as in the
reference federation engine, `metadata` / `manifest_json` are mapped to
**String** entity fields. The changelog uses a `${json.type}` property:
**`jsonb` on Postgres**, **`clob` on the H2 slice-test DB** (H2 has no `jsonb`
type; `clob` reads back as String on both). Likewise `${str.type}` is `text` on Postgres but
`varchar(1024)` on H2 (H2 refuses to index/UNIQUE a `CLOB`). The same changelog
therefore applies on real Postgres and on the H2 PG-compat test DB.

**The `metadata` / `manifest_json` columns are ALREADY real `jsonb` on
Postgres, not `text`.** `${json.type}` has resolved to `jsonb` since the first
changeset that creates these columns (`010-federation-modules.xml`,
`011-user-modules.xml`); there is no pending `ALTER COLUMN … TYPE jsonb`. Reading needs no bespoke converter:
`R2dbcConvertersConfig` builds
its custom-conversions list from `dialect.getConverters()`, and Spring Data
R2DBC's `PostgresDialect` ships a `Json→String` reading converter, so a `jsonb`
column decodes straight to the entity's `String` field. Writing works too: PostgreSQL's
extended query protocol infers an unspecified bind parameter's type from the
target column (`jsonb`), so a plain `String` write binds without an explicit
cast or `io.r2dbc.postgresql.codec.Json` wrapper. This was **live-verified** against the
running `federation-db` container's real Postgres (not just the H2 slice
tests): `\d federation_modules` shows `metadata | jsonb`, and a parameterized
insert/read-back round-trip of a JSON string through an unspecified-type bind
parameter confirmed the write path.

## Security

`SecurityConfig` (`@EnableWebFluxSecurity` + `@EnableReactiveMethodSecurity`):

- Casdoor JWT resource-server; authorities from the **commons converter**
  (`CasdoorAuthorities`: roles, permissions with the reserved-prefix guard,
  `isAdmin`, the `ROLE_USER` floor, the issuer-keyed `DOMAIN_<x>`), unit-tested.
- Profile split for the springdoc spec/UI: **permitAll** under `dev`/`test` (so
  `gen:fetch` can curl `/v3/api-docs` without a token), **ROLE_ADMIN** in prod.
- Probes `/actuator/health`, `/actuator/health/**` and `/actuator/info` are
  **permitAll**; only `health` and `info` are exposed. Every other `/actuator/**`
  path is **ROLE_ADMIN / SUPERADMIN**, declared right after the probes, so a wider
  exposure list (an env override, a new starter) fails closed instead of falling
  through to the `authenticated()` floor (`ActuatorGateSliceTest`).
- Path rules (all declared before the `anyExchange().authenticated()` catch-all):
  vanity + capabilities = **permitAll** (public reads); username = **ROLE_SERVICE
  / ADMIN** (internal oracle); modules + overrides = **ROLE_ADMIN**; moderation =
  **ROLE_MOD / ADMIN** (decide narrowed to ADMIN; the self-service
  `recommend-instance-block` sub-path is instead **ROLE_MATRIX / MASTODON only**,
  declared before the mod-only catch-all, and so is the internal
  `instance-blocks` read, **ROLE_SERVICE / ADMIN**); findings = **authenticated** to file
  (about the caller's own content), **ROLE_MOD / ADMIN** to list/resolve,
  **ROLE_SERVICE / ADMIN** for the internal `resolved` reconcile read; manifest +
  bundles = **authenticated** (bundle owner = JWT subject, enforced in the
  service). `SUPERADMIN` is added to every privileged gate.
- A **`RoleHierarchy`** bean (`SUPERADMIN > ADMIN`, `SUPERADMIN > MOD`,
  `SUPERADMIN > USER`) is wired into `@EnableReactiveMethodSecurity`, so
  `@PreAuthorize` gates expand the same way the path-level `hasAnyRole(...)` rules
  do. Without it, `@PreAuthorize`-only controllers (e.g.
  `UsernameAvailabilityController`) would wrongly 403 a SUPERADMIN caller even
  though the path rule and the OpenAPI contract admit it. SUPERADMIN does **not**
  imply ADMIN⇄MOD (siblings); only the top-down edges are declared.
- **API↔API mTLS (server side).** Disabled by default (`server.ssl.enabled=false`,
  `client-auth=none`) so local/dev/CI run plaintext. In-cluster, the deployment
  mounts the PKCS12 keystore (Vault-PKI identity) + truststore (cluster CA) and
  sets `SSL_ENABLED=true` / `SSL_CLIENT_AUTH=need`, so the TLS handshake **requires
  a client cert chaining to the cluster CA** (TLSv1.3 floor). A caller not
  deployed and signed by the Vault/ESO PKI process cannot reach the API at all.
  `SECURITY.md` has the wiring.
- **Response headers** on both chains: `Content-Security-Policy: default-src 'none';
  frame-ancestors 'none'` on top of Spring Security's defaults (`nosniff`,
  `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`).
  No `Strict-Transport-Security` or `Permissions-Policy`: this is a JSON API behind
  the TLS front door. CSRF is disabled (stateless bearer-token API).
- **MFA step-up ships dark.** `app.mfa.enabled` (default `false`) and
  `app.mfa.freshness-window` (default `600000` ms) feed the commons converter. With the
  default the `MFA_SATISFIED` marker is never produced. Two privileged write
  surfaces are wrapped in `SecurityConfig.stepUp`: the mutating verbs
  (POST/PUT/PATCH/DELETE) of `/api/federation/admin/modules/**` and
  `POST /api/federation/moderation/{id}/decide`. While the flag is off the wrapper
  returns the route's own rule unchanged; once it is on, the caller must satisfy
  that rule **and** hold `MFA_SATISFIED`, which the converter derives only from a
  fresh `mfa_satisfied_at` claim (a forged `permissions` entry is dropped). Reads
  and `refer` are not step-up gated (`MfaStepUpPathGateSliceTest`).
- **Bean Validation** on all write/path inputs (`ValidationPatterns` +
  `ValidationExceptionHandler`), so API-enforced vocabularies match the DB CHECK
  constraints (the `018` enum parity).

## Bundle storage

Pluggable `BundleStorage` (from the reference engine's `UploadStorage`),
selected by `app.bundles.storage`:
- **`filesystem`** (default): fully functional; opaque locator
  `file:/…/<slug>/<content-hash>`, zip-slip-safe reads.
- **`s3`** ✅: S3-compatible storage that
  works against AWS S3 in prod and **MinIO** in dev/CI (point
  `app.bundles.s3.endpoint` at the MinIO container). Bundle files land under
  `s3://<bucket>/<slug>/<contentHash>/`; locator `s3://<bucket>/<slug>/<hash>`.
  Ported from the reference engine's `S3UploadStorage`; all calls go through an
  `S3Ops` facade so it unit-tests cleanly. Select with `app.bundles.storage=s3` and set
  `app.bundles.s3.bucket` / `.endpoint` / `.region`.

**Owner-scoped writes (A01 / CWE-639, IDOR).** The bundle WRITE path is
owner==JWT-subject scoped: `PUT /bundles/{slug}` supersedes only the **caller's
own** prior active version, so a caller can never supersede or overwrite another
owner's bundle (a non-owner write leaves the victim's row untouched). Likewise
`GET /bundles/slug/{slug}/body` (read-my-card-body) and `DELETE /bundles/{slug}`
operate on the caller's own active row only; a non-owner gets `404`, never
another user's bytes. `ROLE_ADMIN` may act regardless of owner.

## Manifest cache

Best-effort Cassandra write-through (`CassandraManifestCache`, from
admin-bff's `CassandraRouteMirror`): lazy/gated `CqlSession`, blocking calls on
`boundedElastic`, every failure swallowed. **Disabled by default**
(`app.manifest-cache.cassandra.enabled=false`), so the `NoopManifestCache` wins and
the read path always renders from Postgres. Cassandra auto-config is excluded, so
startup never depends on a reachable cluster.

**Per-brand cache key.** Every `ManifestCache` operation
(`put`/`get`/`invalidate`) is keyed by `domain`. `CassandraManifestCache` stores
each brand's manifest under its own Cassandra partition key
(`"manifest:" + domain`, see `CassandraManifestCache.key`). `ManifestService`
writes through ANY brand's public-safe render (no internal rows, not the
SUPERADMIN cross-domain superset) under that brand's OWN key, so a brand-B poller is never served brand-A's
cached body, and a brand-B mutation (`OverrideService.applyUserScope` /
`clearScopeBySource`) invalidates only brand-B's row.

## Build & test

```bash
./mvnw test          # @DataR2dbcTest slices over H2-PG-compat + the REAL Liquibase
                     # changelog; filesystem storage in a temp dir; Cassandra
                     # disabled (noop) — these slices need no external infra. BUT the
                     # full-context @SpringBootTest suites in the same run (see below)
                     # extend commons.testsupport.PostgresTestSupport and spin up a
                     # REAL Postgres via Testcontainers, so a working Docker daemon
                     # IS required to run `./mvnw test` to completion (CI's `test:mvn`
                     # job attaches a `docker:27-dind` service for exactly this).
./mvnw package       # builds target/federation-0.6.0-beta.1.jar
./mvnw -Pnative native:compile   # GraalVM binary (needs a GraalVM host)
make pentest         # local pen-test self-scan: pentest-sca + pentest-dast
make pentest-sca     # OWASP Dependency-Check (CVSS >= 9 fails)
make pentest-dast    # ZAP/nuclei via the generator harness; skipped unless DAST_TARGET_URL is set
```

Representative tests (the `@DataR2dbcTest` repository slices need no external infra;
the `@SpringBootTest` full-context suites need Docker for a Testcontainers
Postgres; see `FederationApplicationContextTest` and `application-test.yml`):
- `ManifestServiceTest` / `ManifestDomainCutTest`: the keystone. Filtering by
  visibility / enabled / circuit-state / scope-override, the per-domain vs
  superadmin cut, and cache write-through.
- `CapabilityServiceTest` / `CapabilityEndpointTest`: the public projection.
- `VanityServiceTest` / `VanityControllerTest`: the public profile resolve and the
  suspension 404.
- `VanityPublishServiceTest`: the owner-scoped self-publish/unpublish WRITE path.
  Owner-or-admin gating, reserved/confusable rejection, the no-uploaded-bundle 404
  (never a fabricated success), the upsert deriving `remoteEntryUrl`/`contentHash`
  from the caller's own bundle, an existing circuit-break surviving a republish,
  unpublish flipping to `internal`/disabled without deleting the row, and a
  republish refusing (409, never a silent re-enable) to override the admin
  per-module kill-switch (`OverrideController` `action=unpublish`, which sets only
  `enabled=false` and leaves `visibility=public`). Recovery from that state is
  admin-only, via `POST /api/federation/overrides/{moduleSlug}/rearm`.
- `AdminModuleServiceTest` / `AdminModuleEndpointTest` /
  `AdminModulePathGateSliceTest`: the SUPERADMIN `/admin/modules` control plane.
  Create-with-defaults (`kind=remote-shell`, `visibility=internal`,
  `enabled=false`, `domain=default`), refresh-in-place (`id`/`createdAt` stable, an
  OMITTED `enabled` never silently disabling the row), the write guards
  (`profile-*` slug, non-http(s) `remoteEntryUrl`, malformed
  `metadata`/`mountAt`/`requiresRole`; each 400 with a repo re-read proving
  nothing persisted), a circuit-break kill surviving wizard re-POSTs, soft-disable
  keeping the row while the REAL manifest render drops it, and the gate NARROWNESS
  (a per-brand ADMIN is 403 on every verb, victim row proven unchanged).
- `UsernameAvailabilityServiceTest` / `UsernameSkeletonServiceTest`: the
  confusable gate, including the exact-vs-fuzzy reserved-match tiers (`reason=reserved`
  never overridable vs `reason=confusable` ROLE_ADMIN-overridable).
- `SystemFindingServiceTest` / `SystemFindingRepositoryTest` /
  `SystemFindingResolvedEndpointTest`: the automated findings queue. File/list/
  resolve, domain scoping, and the cursor-paged `resolved` reconcile read
  (cross-domain for SERVICE/SUPERADMIN, own-brand for a per-domain ADMIN).
- `ModerationRecommendInstanceBlockRoleGateTest` / `ModerationDecideEscalationTest`:
  the self-service ROLE_MATRIX/MASTODON filing path (fail-closed: no MOD/ADMIN/
  SUPERADMIN hierarchy edge admits it) and the MOD-vs-decide method-security
  boundary.
- `FederationModuleRepositoryTest`, `UserModuleRepositoryTest`,
  `ModerationAndOverrideRepositoryTest`, `DomainScopedRepositoryTest`: R2DBC
  slices over the real changelog (including the `026` domain-pinned finders).
- `MultiIssuerSecuritySliceTest` / `SecurityConfigPathGateSliceTest` /
  `AdminModulePathGateSliceTest` (see
  `docs/testing/MULTI-ISSUER-SLICE.md`) / `DomainAuthzEndpointTest`: the Casdoor
  authority mapping (including the authority-injection regressions), the multi-issuer
  fail-closed decoder, and HTTP authz per role.
- `FederationApplicationContextTest`: full-context boot with degraded defaults.

## Releases (beta and stable channels)

The version is the project `<version>` in `pom.xml`, currently `0.6.0-beta.1`.
`.github/workflows/release.yml` publishes `ghcr.io/hugmesh/hugmesh-federation-api`,
and the release channel comes from the tag (`scripts/release-channel.sh` decides it;
`scripts/test-release-channel.sh` tests it and runs first in the version job):

- a push to `main` pushes `:main` and `:sha-<12 hex>`;
- a push to `release/X.Y` pushes `:sha-<12 hex>` only (the pom must be on `X.Y.*`;
  any other `release/*` name is refused);
- the tag `vX.Y.Z-beta.N` (beta channel, the commit must be on `main`) pushes
  `:X.Y.Z-beta.N`, `:beta` and `:sha-<12 hex>`, and creates a GitHub Release marked
  prerelease and not latest;
- the tag `vX.Y.Z` (stable channel, the commit must be on `release/X.Y`) pushes
  `:X.Y.Z` and `:sha-<12 hex>`, plus `:X.Y` when no newer `vX.Y.*` is published and
  `:latest` when no newer stable `vA.B.C` is published. A patch on an older line
  moves `:X.Y` but not `:latest`, and its GitHub Release is not marked latest;
- any other tag (for example `-rc.N`) is refused. The tag must equal `v` + the pom
  version, and an existing `:X.Y.Z` / `:X.Y.Z-beta.N` is never overwritten: a beta
  fix raises N (`-beta.2`), a stable fix is the next patch on `release/X.Y`;
- a manual dispatch on a `v*` tag re-runs that release; on `main` or `release/X.Y`
  it is a branch build. A dispatch re-run only helps when the image was never
  pushed: once `:<version>` exists the run stops at the overwrite check. If only
  the GitHub Release step failed, use "Re-run failed jobs" on the original run;
  whether `:X.Y`, `:latest` and the Latest mark move is decided again right before
  the push and right before the release is created, so a re-run never moves them
  back to an older line.

Every pushed tag is checked to resolve to the one signed digest. The image build
needs the `net.hugmesh` libraries (parent `2.10.0-beta.1`, commons `2.3.0-beta.1`)
to be readable from GitHub Packages first, and the `PACKAGES_READ_TOKEN` secret.
Jobs run on the runner named by the `RUNS_ON_PUBLISH` variable (a JSON array)
for `main`, `v*` tags and their dispatches, and on hosted `ubuntu-latest`
otherwise (`release/X.Y` included) or when the variable is unset.

## Configuration (env)

| Env | Default | Purpose |
|---|---|---|
| `CASDOOR_ISSUER_URI` | `https://id.hugmesh.net` | single-issuer JWT issuer |
| `CASDOOR_JWKS_URI` | (derived: `CASDOOR_ISSUER_URI` + `/.well-known/jwks`) | overrides the JWT `jwk-set-uri` so an in-container resource server fetches signing keys directly (e.g. `http://casdoor:8000/.well-known/jwks`) instead of via OIDC discovery against a possibly browser-only `CASDOOR_ISSUER_URI` |
| `APP_TENANCY_ISSUERS` | (empty) | multi-brand `iss=domain,…` CSV (gates the multi-issuer decoder) |
| `SPRING_R2DBC_URL` / `_USERNAME` / `_PASSWORD` | …`/federation` | runtime DB |
| `SPRING_LIQUIBASE_URL` / `_USER` / `_PASSWORD` | …`/federation` | migration DB |
| `APP_BUNDLES_STORAGE` | `filesystem` | `filesystem` \| `s3` |
| `APP_BUNDLES_DIR` | `/var/hugmesh/federation/bundles` | filesystem root |
| `APP_BUNDLES_MAX_BYTES` | `268435456` (256 MiB) | max bytes accepted on a single `PUT /bundles/{slug}` before a 413 (streamed cap, staged file cleaned up) |
| `APP_BUNDLES_S3_BUCKET` | `hugmesh-federation` | S3 bucket (when `storage=s3`) |
| `APP_BUNDLES_S3_ENDPOINT` | (empty) | S3 endpoint override (point at MinIO in dev/CI) |
| `APP_BUNDLES_S3_REGION` | `us-east-1` | S3 region |
| `APP_BUNDLES_S3_ACCESS_KEY` / `_SECRET_KEY` | (empty) | S3 credentials |
| `MANIFEST_CACHE_ENABLED` | `false` | enable the Cassandra cache |
| `MANIFEST_CACHE_CASSANDRA` / `_KEYSPACE` / `_LOCAL_DC` | `cassandra.hugmesh-pki.svc.cluster.local:9042` / `hugmesh_federation` / `dc1` | Cassandra contact point, keyspace, local datacenter |
| `MANIFEST_CACHE_CASSANDRA_AUTH_ENABLED` (+ `_USERNAME` / `_PASSWORD`) | `false` | CQL authentication |
| `MANIFEST_CACHE_CASSANDRA_SSL_ENABLED` (+ `_SSL_TRUSTSTORE`, `_SSL_KEYSTORE` and their `_PASSWORD`s) | `false`; truststore `/stores/cassandra-truststore.p12` | CQL TLS |
| `SSL_ENABLED` / `SSL_CLIENT_AUTH` | `false` / `none` | API↔API mTLS (in-cluster: `true` / `need`) |
| `SSL_KEY_STORE` / `SSL_TRUST_STORE` (+ passwords) | `/stores/…p12` | PKCS12 identity + cluster-CA truststore |
| `SPRING_PROFILES_ACTIVE` | (prod) | `dev` / `test` open the spec |

Two more properties are not in `application.yml` at all and have no env var:
`app.mfa.enabled` (`false`) and `app.mfa.freshness-window` (`600000` ms). Their
defaults are the `@Value` fallbacks in `SecurityConfig`.

## Deferred / stubbed (honest)

Intentionally NOT implemented in the scaffold:

- **Full upload pipeline.** `BundleService.put` stages, content-hashes and installs
  a **single** entry file. The reference engine's multi-file **zip** pipeline
  (zip-slip validation, `manifest.json` schema check, `register.sql` execution) is
  not ported. Port it from the reference engine's upload service when needed.
- **`scope=role` is a *content-declared* cut.** It suppresses modules whose
  declared `metadata.requiresRole` equals the target role. There is **no module
  role column** and **no user→role table** in this service (roles live only in the
  Casdoor JWT), so "drop modules **owned by users who hold** role R" cannot be
  expressed here (add a `federation_modules.owner_role` column or a Casdoor
  user-roles lookup later). An **audience** cut (filter by the *caller's* roles) is
  rejected because the cached manifest stores a single public-safe view that
  per-caller filtering would poison. Consequence: a module with no `requiresRole`
  is unaffected by a `scope=role` kill.
- **Cassandra cache schema bootstrap.** The cache assumes
  `<keyspace>.federation_manifest (id text PRIMARY KEY, body text, updated_at timestamp)`
  exists. The generator's `manifests/cassandra-init` bootstrap creates it; this service does not.

Shipped, kept here because other docs refer to them:

- ✅ **Vanity PUBLISH path (cross-service).** `VanityPublishService` +
  `VanityController`'s `PUT`/`DELETE /vanity/{username}` are the owner-scoped
  self-publish/unpublish write path (see *Endpoints*). `PUT` fails closed with `409` instead
  of silently re-enabling a row the admin per-module kill-switch
  (`OverrideController` `action=unpublish`) suppressed. That state (row still
  `visibility=public` but `enabled=false`, unlike this service's own
  unpublish, which moves `visibility` to `internal` in the same write) is
  recoverable by an admin ONLY, via `POST /api/federation/overrides/{moduleSlug}/rearm`.
  `hugmesh-user-bff-api`'s `ProfileService.save` calls this endpoint (via
  `FederationApiClient`) when the user opts in or out; see that repo's README.
- ✅ **Moderation auto-apply.** `ModerationService.decide` auto-applies an **approved
  `user-removal`** as an ACTIVE scope=user override via
  `OverrideService.applyUserScope` (action `unpublish`, domain = the decided row's
  own brand), tagged `reason='moderation_request:<id>'` so the decision row and the
  override row stay independently auditable. A **denied** re-decision rearms ONLY
  that request's own row(s) via `clearScopeBySource`. An **approved
  `instance-block` stays decision-only**: this catalogue has no
  remote-instance surface, and the approved row is the auditable authorisation signal
  for the homeserver-level block executed by the mod/admin surfaces.
- ✅ **`recommend-instance-block`.** `user-bff-api`'s
  `POST /bff/user/recommend-instance-block` forwards a plain platform participant's
  own JWT (ROLE_MATRIX/MASTODON). The general
  `POST /api/federation/moderation` surface is MOD/ADMIN/SUPERADMIN-only, and no
  `RoleHierarchy` edge runs MATRIX/MASTODON → MOD, so that caller could not reach it.
  The dedicated, narrower `POST /api/federation/moderation/recommend-instance-block`
  (`kind` hardcoded server-side, no list/refer/decide capability) fixes that without
  widening the general gate. See `ModerationRecommendInstanceBlockRoleGateTest`.
- ✅ **Gateway public-path allowlist (cross-service).** Shipped in
  `hugmesh-gateway`. The shared gateway image ends every chain with
  `anyExchange().authenticated()`. The three entries `/api/federation/vanity`,
  `/api/federation/vanity/**` and `/api/federation/capabilities` live in the gateway's
  `FE_SHELL_PUBLIC_GET_PATHS` constant (`SecurityConfig.java`, not in `PUBLIC_PATHS`),
  which applies on the fe tier only and to GET only. `CanonicalSeed.java` seeds the
  same three routes as `PUBLIC`, so the fe-gateway no longer 401s the anonymous public
  read before it reaches federation. The compose route-access seed
  (`compose/route-access-seed.sql`) carries the same rows since `hugmesh-gateway`
  PR #36 (issue #34).

## Roadmap

> **State convention:** ✅ shipped (merged to `main`) · 🚧 in-flight (code on an
> open branch/PR, not yet merged) · 🔭 planned (design only, no code). Every item
> below is 🔭 or 🚧: not shipped in this repo, so do not treat it as implemented.

Cross-service / platform roadmap (other repos own the bulk; noted here for shape):

- 🔭 **Casdoor MFA enforcement** (platform auth roadmap; design-complete, admin-bff
  Liquibase 150-band, `gateway_route_access.mfa_required` fail-closed gating). The
  shared commons converter can emit the `MFA_SATISFIED` authority (parity with
  the gateway) once `app.mfa.enabled` is turned on (default `false`). The federation
  side is in place and dark: the step-up wrapper on the `/admin/modules` writes and
  on `moderation/{id}/decide` (see *Security*) does nothing until the platform
  flips the flag. What remains is the platform-wide flip, owned elsewhere.
- 🚧 **Superadmin Service Catalog TAILSCALE-VPN-ONLY federated remotes.** The in-flight
  superadmin Service Catalog will register tailnet-only federated remote modules in
  *this* registry as a future module class (off the public UI, gateway role-blocked
  and authguarded). It is not yet a registered module kind here. ✅ The **registration write
  surface shipped**: the SUPERADMIN-only `/api/federation/admin/modules`
  upsert/soft-disable API (see *Endpoints*) is what admin-bff's Service Store
  federate action calls; a freshly federated module lands `visibility=internal,
  enabled=false`, dark until deliberately enabled.

## Conventions mirrored

- **Engine** = the reference DB-backed federation engine: `federation_modules`
  (`db/changelog/018`), `FederationController` (reactive `findAllByEnabledTrue →
  DTO`), `UploadStorage` (pluggable filesystem|S3, opaque locator) +
  `AssetController` reactive serving + content-hash versioning + a scope triple
  (`all|role|user`).
- **Conventions** = `hugmesh-admin-bff-api`: reactive WebFlux security
  (profile-split filter chains), R2DBC + JDBC-only-for-Liquibase, `CassandraRouteMirror`
  best-effort mirror, springdoc, native hints, Dockerfile, `.gitlab-ci.yml`,
  H2-PG-compat slice tests over the real changelog.
- **Auth / tenancy** = `hugmesh-gateway`: the `CasdoorAuthorities` converter,
  `DomainRegistry`, `Roles` helpers and `TenancyResourceServerConfig` started as the
  gateway's code and now live in `hugmesh-commons`, so authorities + domain
  derivation are identical across the platform.
