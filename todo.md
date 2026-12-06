# Brutal NetVOLT Code Review

- **Reviewed repository:** `ashalseef-ui/NetVOLT`
- **Reviewed commit:** `a6fbcf4`
- **Scope:** frontend, backend, authentication, scanning, local agent, database, exports, build/runtime, tests, and maintainability.

---

## Executive Verdict

The project is an impressive prototype with broad functionality, but it is not production-ready.

The codebase has good ambition, reasonable module separation, strong test coverage for several backend features, and no dependency vulnerabilities according to `npm audit`. However, several release-blocking issues remain:

1. The documented production start command is broken.
2. Remote authentication can be disabled because remote-host detection is incorrect.
3. The application ships with a known `admin/admin` account.
4. Scanning has insufficient global resource limits.
5. The frontend bundle is oversized and several components are unmaintainably large.
6. Security claims in the README are stronger than the actual implementation.
7. There is no browser/E2E coverage for the most important user flows.

### Blunt Rating

| Area | Rating |
|---|---|
| Product ambition | 9/10 |
| Backend architecture | 7/10 |
| Frontend architecture | 5/10 |
| Security model | 5/10 |
| Production readiness | 3/10 |
| Maintainability | 4/10 |
| Test coverage quality | 6/10 |
| Documentation accuracy | 4/10 |

---

## Release-Blocking Findings

### 1. Production startup is broken
- **Severity:** Critical
- **File:** `package.json:8`

```json
"start": "node server.ts"
```

`server.ts` imports TypeScript source using `.js` extensions:

```ts
import { createNetVoltApp } from "./server/app.js";
```

But there is no compiled `server/app.js`. The repository contains `server/app.ts`.

Actual smoke test result:

```text
> netvolt@1.0.0 start
> node server.ts

Error [ERR_MODULE_NOT_FOUND]:
Cannot find module '/tmp/NetVOLT/server/app.js'
```

This fails even on Node v22.23.4.

The README claims:
> `npm start` — Run production Node server

That claim is false.

**Why this is bad:**
You have a successful frontend build but no successful production server build. The application is effectively development-only unless users run it through `tsx`.

**Fix:**
Choose one real deployment strategy:

```json
{
  "scripts": {
    "dev": "tsx server.ts",
    "build": "tsc -p tsconfig.server.json && vite build",
    "start": "node dist-server/server.js"
  }
}
```

Or use a runtime that actually supports the TypeScript dependency graph:

```json
"start": "tsx server.ts"
```

The first option is better for production.

Also add a CI smoke test:

```bash
npm run build
npm start
curl http://127.0.0.1:3000/api/health
```

This issue alone should prevent a release.

---

### 2. Remote authentication detection is wrong
- **Severity:** Critical
- **File:** `server/features/auth/auth.service.ts:60-67`

```ts
isRemoteBindActive(): boolean {
  return (
    this.config.isStandaloneLocal &&
    this.config.bindHost !== "127.0.0.1" &&
    this.config.bindHost !== "localhost" &&
    this.config.bindHost !== "::1"
  );
}
```

The problem is this condition: `this.config.isStandaloneLocal`

Hosted mode defaults to `bindHost = "0.0.0.0"`, but `isStandaloneLocal` is `false`. Therefore, the function returns `false` even though the server is publicly bound.

**Exploit path:**
1. Hosted deployment starts on `0.0.0.0`.
2. Authentication is initially enabled.
3. An administrator calls `POST /api/auth/require-auth`:
   ```json
   {
     "enabled": false
   }
   ```
4. `isRemoteBindActive()` returns `false`.
5. The server allows authentication to be disabled.
6. The entire application becomes unauthenticated.

The same problem affects `server/features/auth/auth.routes.ts:107`:

```ts
if (!enabled && authService.isRemoteBindActive()) {
  return res.status(400).json({
    error: "Login cannot be disabled when bound to a non-loopback address."
  });
}
```

**Fix:**
Remote binding must be based on the actual bind address, not standalone mode:

```ts
isRemoteBindActive(): boolean {
  const host = this.config.bindHost.trim().toLowerCase();

  return !["127.0.0.1", "localhost", "::1"].includes(host);
}
```

Better:

```ts
import net from "node:net";

isRemoteBindActive(): boolean {
  const host = this.config.bindHost.trim().toLowerCase();

  if (host === "localhost" || host === "::1" || host === "127.0.0.1") {
    return false;
  }

  return true;
}
```

Add an integration test for:

```text
NETVOLT_LOCAL != 1
NETVOLT_BIND = 0.0.0.0
POST /api/auth/require-auth { enabled: false }
=> 400
```

---

### 3. Default `admin/admin` is an unacceptable production default
- **Severity:** Critical
- **Files:**
  - `server/features/auth/auth.service.ts:43-57`
  - `README.md:18`
  - `src/features/auth/LoginGate.tsx:73-77`

```ts
password_hash: hashPassword("admin")
```

The UI explicitly displays: `Default credentials: admin / admin`
The README also advertises these credentials.

**Why this is bad:**
If the app is accidentally bound to a LAN or public interface, the first attacker only needs to try the documented credentials. This is made worse by the authentication bug above: hosted deployments can potentially turn authentication off.

**Better behavior:**
On first boot:
- Generate a random administrator password.
- Print it once to the console.
- Require password rotation before allowing the user into the application.
- Refuse startup on non-loopback interfaces until an initial admin password is supplied through an environment variable or setup flow (e.g., `NETVOLT_INITIAL_ADMIN_PASSWORD=` or require an interactive setup token).

At minimum:

```ts
if (isRemoteBindActive() && usingDefaultPassword) {
  throw new Error(
    "Refusing remote startup while the default administrator password is active."
  );
}
```

Also enforce a realistic password policy. Four-character setup passwords are too weak:

```ts
if (password.length < 12) {
  throw new Error("Password must be at least 12 characters.");
}
```

---

### 4. The scan engine can be abused to consume the entire machine
- **Severity:** High
- **Files:**
  - `server/features/discovery/scan.coordinator.ts`
  - `server/core/net/ipRange.ts`
  - `server/features/ops/settings.repo.ts`
  - `server/features/discovery/discovery.routes.ts`

The scanner supports:

```text
max_cidr_hosts: 65536
scan_concurrency: 256
```

The coordinator can run up to:

```ts
const poolSize = Math.min(
  Math.max(1, concurrency),
  ips.length > 256 ? 64 : 128,
  ips.length
);
```

**Problems:**
- No global maximum number of active scans.
- No per-user scan quota.
- No queue.
- No timeout for the entire scan.
- No CPU/memory budget.
- No total port-count cap.
- Large scans can be confirmed by one request.
- Scheduled scans can overlap.
- Multiple administrators can launch scans concurrently.
- Settings can increase scan limits without meaningful validation.

The per-port range cap is only 1,000 ports:

```ts
if (b - a > 1000) {
  throw new Error(...)
}
```

But a user can submit many ranges and create a very large total port list.

**Fix:**
Implement:

```ts
const MAX_ACTIVE_SCANS = 2;
const MAX_TOTAL_TARGETS = 4096;
const MAX_TOTAL_PORTS = 2000;
const MAX_SCAN_DURATION_MS = 30 * 60 * 1000;
```

Also:
- Reject a new scan when the queue is full.
- Deduplicate identical scans.
- Cancel scheduled scans if an equivalent scan is active.
- Validate all settings against hard-coded safe bounds.
- Add backpressure to database writes and SSE updates.

---

### 5. The local agent has an unbounded in-memory scan registry
- **File:** `shared/agentScript.ts:116-117`

```python
SCANS = {}
SCANS_LOCK = threading.Lock()
```

Every scan is permanently retained (`SCANS[scan_id] = {...}`). There is no deletion of completed or failed scans.

**Impact:**
Anyone with the agent token can repeatedly start scans and cause unbounded memory growth. The agent is intended to run continuously on user machines, so this is not theoretical.

**Fix:**
Add TTL cleanup:

```python
SCAN_RETENTION_SECONDS = 3600
MAX_RETAINED_SCANS = 20
```

Periodically delete old completed scans. Also reject new jobs when the maximum number of active scans is reached.

---

## Backend Review

### `server/app.ts`
**Good:**
- Disables `x-powered-by`.
- Adds several useful security headers.
- Uses a central application context.
- Separates repositories, services, and routers.
- Applies authentication before feature routers.

**Problems:**
- **Weak Content Security Policy (`server/app.ts:89-91`):**
  ```ts
  "script-src 'self' 'unsafe-inline' 'unsafe-eval'",
  "style-src 'self' 'unsafe-inline'",
  ```
  `unsafe-eval` significantly weakens CSP. `unsafe-inline` also reduces the value of the policy. If the application ever has an XSS bug, the CSP will provide limited protection.
  Fix by using:
  - nonce-based scripts,
  - hashed inline styles,
  - no `unsafe-eval`,
  - no inline event handlers.
- **Security headers are incomplete:**
  Missing or underdeveloped:
  - `Strict-Transport-Security` when HTTPS is used.
  - `Cross-Origin-Opener-Policy`.
  - `Cross-Origin-Resource-Policy`.
  - Explicit `Cache-Control: no-store` for sensitive API responses.
  - Rate limiting on API routes other than login.
- **No centralized error middleware:**
  Every router manually catches errors. This creates inconsistent error behavior and makes it easy for one route to leak stack traces or return accidental 500 responses.
  Add a final error middleware:
  ```ts
  app.use((err, _req, res, _next) => {
    console.error(err);
    res.status(500).json({ error: "Internal server error" });
  });
  ```
  Do not return raw `err.message` in production unless the message is explicitly classified safe.

### `server/features/auth/auth.service.ts`
**Good:**
- Uses `scrypt`.
- Uses random salts.
- Uses `timingSafeEqual`.
- Stores hashed session tokens instead of raw tokens.
- Deletes other sessions during password change.
- Implements basic login throttling.

**Problems:**
- **`verifyPassword()` can throw on malformed stored values:** `const expected = Buffer.from(hexHash, "hex");` — Malformed internal database values can result in exceptions rather than a clean failed login. Use safe parsing and catch errors.
- **Login rate limiting is process-local (`private loginAttempts = new Map<string, ...>();`):** Fails in multi-process deployment, clustered Node, container replicas, and server restarts. Vulnerable to memory pressure from many unique IPs, although the map has a rough cap. Use a shared store or a bounded token-bucket implementation.
- **No session rotation after privilege changes:** If an administrator changes a user’s role elsewhere in the future, existing sessions are not necessarily invalidated. The current code has no clear user-management implementation despite the UI claiming “Users & Auth”.
- **Password policy is weak:** Initial password minimum 4 characters, changed password minimum 6 characters, no breached-password check, no complexity or passphrase policy, no maximum login session control.
- **Authentication state is lost on browser refresh:** The token is intentionally kept only in JavaScript memory (`let memoryToken: string | null = null;`). That is safer against persistent theft but creates a poor user experience: a page refresh logs the user out. If this is intentional, the UI should say so. A secure `HttpOnly`, `SameSite=Strict`, `Secure` session cookie would be a better production solution.

### `server/features/auth/auth.middleware.ts`
```ts
if (user && user.role !== "admin") {
  return res.status(403)...
}
next();
```
This middleware allows unauthenticated access whenever authentication is disabled. That may be intentional for loopback development, but it is dangerous as a general authorization primitive. The middleware itself does not know whether the request is authenticated or whether the server is safely bound to loopback.

Better:

```ts
if (!req.user) {
  return res.status(401).json({ error: "Authentication required" });
}

if (req.user.role !== "admin") {
  return res.status(403).json({ error: "Administrator access required" });
}
```

Only bypass this behavior through a clearly named local-development middleware.

### `server/features/auth/auth.routes.ts`
**Problems:**
- `/setup` depends on `countUsers() === 0` without an explicit transaction. Two simultaneous setup requests could race.
- `/logout` returns success even when unauthenticated. That is harmless but hides client errors.
- `/change-password` leaks detailed password validation errors.
- `/vault-unlock` accepts a potentially large passphrase without a maximum length.
- `/require-auth` is directly affected by the remote-binding bug.
- Sensitive operations do not appear to have audit events.

Add:
- transaction around first-admin setup,
- maximum request field lengths,
- audit log entries for password changes, vault unlocks, auth disabling, and cleanup,
- explicit authorization middleware.

### `server/features/credentials/credentials.routes.ts`
```ts
const { id, name, kind, secret } = req.body || {};
```
The endpoint accepts arbitrary secret object contents.

**Problems:**
- No schema validation.
- No maximum field sizes.
- No validation of SNMP protocol values.
- No validation of SSH private-key format.
- No validation of WinRM options.
- An attacker with admin privileges can store arbitrarily large encrypted blobs.
- The supplied `id` is accepted from the client, enabling overwrites if the repository allows it.

Use Zod, Valibot, or JSON Schema. Define separate schemas for SNMP v1/v2c, SNMP v3, SSH, and WinRM. Reject unknown fields and cap all strings.

### `server/features/discovery/discovery.routes.ts`
**Problems:**
- **Schedule validation is too weak:** `interval_minutes: Number(interval_minutes || 60)` accepts `0`, negative intervals, `Infinity`-like edge cases depending on input, extremely small intervals, and huge intervals. The `methods` array is also cast instead of validated (`methods: (...) as ScanMethod[]`), which is not runtime validation.
- **`vlan_id` is not validated:** `vlan_id: ... ? Number(vlan_id) : null` accepts `NaN`, fractional VLAN IDs, negative VLANs, and values over `4094`.
- **SSE is not filtered by user:** All authenticated clients receive every scan update (`coordinator.events.on("scan", onScan);`). For a single-user local tool this may be acceptable, but for a hosted multi-user deployment it is a data-isolation problem.
- **SSE has no connection limit:** A client can open many SSE connections. Add per-user and global connection limits.

### `server/features/discovery/scan.coordinator.ts`
**Good:**
This is one of the stronger backend modules:
- Uses cancellation.
- Handles pause/resume.
- Isolates per-host failures.
- Limits worker count.
- Tracks scan progress.
- Performs topology correlation after scanning.
- Has restart cleanup behavior.

**Problems:**
- **Scan status can remain stuck:** Cancellation returns early in several places. The coordinator marks the database record cancelled in `cancelScan()`, but if a cancellation happens during a race between execution and cleanup, status updates can be inconsistent. Add explicit state transitions and a single state machine.
- **Active scan tracking is process-local:** `private activeScanIds = new Set<string>();` fails across multiple server processes and after unexpected termination.
- **Scan snapshots can become stale:** The same mutable scan object is updated and emitted to SSE. Consumers receive object references serialized at different points, which makes behavior harder to reason about. Use immutable update objects or reload state from the repository before emitting.
- **Database writes are frequent:** Progress is persisted every five hosts (`if (completedCount % 5 === 0 || completedCount === ips.length)`). For large scans and multiple workers, this can create unnecessary SQLite contention. Batch progress updates by time and percentage instead.

### `server/core/net/ipRange.ts`
**Good:**
- Handles IPv4 validation.
- Handles CIDR and ranges.
- Deduplicates addresses.
- Validates port ranges.
- Enforces host limits.

**Problems:**
- **Hostname scanning creates SSRF-like behavior:** `const lookup = await dns.lookup(target, { family: 4 });` allows authenticated users to cause the server to resolve and scan arbitrary hostnames. In hosted mode it lets users scan internal services reachable from the server/container.
  Need an explicit security model:
  - local-only mode: allow private targets,
  - hosted mode: block RFC1918, loopback, link-local, metadata IPs, and cloud control-plane ranges unless explicitly enabled,
  - audit every target.
- **The private-IP detector is incomplete:** `isPrivateRfc1918()` only recognizes `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, and `169.254.0.0/16`. It misses or inadequately handles:
  - `127.0.0.0/8`
  - `0.0.0.0/8`
  - `100.64.0.0/10`
  - multicast ranges
  - reserved ranges
  - IPv6 loopback/link-local/private ranges
- **Maximum values are user-configurable without safe upper bounds:** `maxTotalHosts` can come from settings, allowing a malicious or careless admin to cause serious resource usage.

### `server/features/ops/settings.repo.ts`
Too permissive:

```ts
return Number.isFinite(parsed) ? parsed : def;
```

It validates only “is a number”, not whether the number makes sense (e.g., `scan_concurrency = -500`, `max_cidr_hosts = 0`, `stale_after_scans = -1`, `purge_after_days = 0.1`, `snapshot_retention = 999999999`).

Use typed bounded settings:

```ts
const boundedInt = (
  value: string | null,
  fallback: number,
  min: number,
  max: number
) => {
  const n = Number(value);
  return Number.isInteger(n) && n >= min && n <= max ? n : fallback;
};
```

### `server/features/ops/ops.routes.ts`
**Problems:**
- **Export protection is indirect:** `/export/json`, `/export/csv`, `/export/graphml`, `/export/report`, `/agent/script.py` do not declare `requireAdmin`. They are protected only by the global app middleware, and therefore become public when authentication is disabled. Sensitive inventory exports should explicitly require authorization.
- **Backup import can be expensive:** The body is limited to 25 MB, but base64 expands the payload and decoding creates another buffer. There is no strict decoded-size check before processing.
- **No CSRF defense for state-changing requests:** Bearer headers reduce traditional cookie CSRF risk, but the application also uses unauthenticated local mode. If the deployment later moves toward cookies, the current design needs origin checks or CSRF tokens.
- **Cleanup is destructive:** The cleanup confirmation is a static string (`confirm === "CLEANUP"`). That is fine as a UI guard, not as a serious destructive-operation control. Add:
  - explicit scope display,
  - recent authenticated re-verification,
  - audit record,
  - second confirmation for factory reset,
  - backup recommendation or automatic backup.

---

## Frontend Review

### `src/App.tsx`
**Good:**
- Clear top-level workspace composition.
- Feature views are separated into components.
- Navigation state is centralized.
- Security findings are memoized.
- The AI rail integration is coherent.

**Problems:**
- `App.tsx` has become a coordination dump containing many independent pieces of navigation and cross-view state (`quickTarget`, `selectedAssetIp`, `drawerAssetTarget`, `traceQueryPrefill`, `devicesSubTabPrefill`, `assetFilterPrefill`, `topoHealthFilterPrefill`, `aiHighlightIds`, `aiPendingPrompt`, `downloadingZip`).
- Current state transitions are easy to break (e.g., prefill values manually cleared by child callbacks; a forgotten callback leaves stale navigation state behind).
- Refactor into a reducer (`const [workspaceState, dispatch] = useReducer(workspaceReducer, initialState);`) and use route-based navigation instead of a local tab enum so deep links, browser back, refresh, bookmarking, and sharing work naturally.

### `src/shared/hooks/useWorkspaceData.ts`
**Good:**
- Centralizes API synchronization.
- Keeps token in memory.
- Uses one SSE ticket per connection.
- Uses cancellation flags for SSE updates.

**Problems:**
- **Refresh failure is silently flattened:** Any failure becomes “collector offline” (expired session, malformed payload, backend 500, network failure, frontend bug, missing route). Return structured errors and distinguish `401` (sign out), `403` (permission state), `5xx` (backend error), and network failure (offline).
- **No request cancellation:** `refreshAll()` can be called repeatedly while a previous refresh is still running, causing stale responses to overwrite newer state. Use `AbortController` and a request generation counter.
- **SSE reconnection is missing:** If the connection drops, it never reconnects. Add exponential backoff and cleanup.
- **Data loading is all-or-nothing:** Running `topology`, `subnets`, `scans`, `changes`, `capabilities`, `credentials`, `schedules`, and `network-context` in one `Promise.all` means one failed endpoint prevents all successful responses from being applied. Use `Promise.allSettled()` and independent loading/error states.
- **The frontend assumes response shapes:** No runtime validation (`setAssets(topo.assets || []);`, etc.). Use runtime schemas.

### `src/features/auth/LoginGate.tsx`
- Literally tells users `Default credentials: admin / admin` (unacceptable for remote binding, credential vaulting, endpoint auditing, and network discovery).
- Does not offer password reset, account lockout status, session timeout information, or clear distinction between local development and hosted mode.

### `src/features/discovery/LocalAgentCard.tsx`
**Problems:**
- **Agent token is not persisted safely:** User must paste the token on each remount (storing in `localStorage` would be dangerous; use a short-lived pairing flow).
- **CORS and origin setup is user-hostile:** Telling users to run `python3 netvolt_agent.py --allow-origin <current origin>` is fragile across changing preview URLs, HTTP/HTTPS mismatches, port changes, mobile access, and reverse proxies. Use a pairing endpoint or one-time browser pairing code.
- **Import failure is not handled cleanly:** If `/api/devices/import` fails after a local scan completes, the scan result remains only in the agent. Add a clear “download result” fallback.
- **No protection against duplicate polling:** Slow in-flight requests can resolve after timer cleanup. Use an `AbortController`.

### `src/features/topology/TopologyView.tsx`
Over 50 KB combining data filtering, graph selection, topology layout behavior, exports, printing, manual link editing, dependency loading, presets, UI rendering, and fullscreen behavior.

**Concrete issues:**
- **$O(n^2)$ filtering patterns:** `links.some(...)`, `interfaces.find(...)`, `links.filter(...)` inside loops over assets. Build indexed maps once (`interfaceById`, `linksByAssetId`).
- **PDF export uses `document.write`:** `doc.write(\`...${svgMarkup}...\`)` is a dangerous pattern and causes browser compatibility and popup/print timing issues. Use a dedicated print route or sanitized DOM tree.
- **PNG export has incomplete cleanup:** Object URL is revoked only after image load. Add `img.onerror` cleanup and revoke all created URLs.
- **Topology positions are saved individually through one bulk endpoint without validation visibility:** Backend should validate coordinate bounds and ownership of asset IDs.

---

## Build and Dependency Review (`package.json`)

**Good:**
- Reasonable dependency set, uses lockfile, has build/test/lint/dev scripts, zero `npm audit` vulnerabilities.

**Problems:**
- **Bun is used but not declared:** Project command paths use Bun and `bun.lock` is the only lockfile, while README documents `npm`. Choose one package manager (commit `package-lock.json` for npm or commit a clear Bun prerequisite).
- **`lint` is not linting:** `"lint": "tsc --noEmit"` is type checking, not linting. Add ESLint or Biome with React hooks rules and security rules.
- **No formatting check:** No Prettier/Biome formatting gate.
- **No production server build:** Causes broken `npm start`.
- **Vite bundle size:** `index.js: 832.93 kB` (gzip: `198.82 kB`), exceeding Vite's 500 KB chunk warning. Lazy-load feature screens with `React.lazy()` and `Suspense`.

---

## Local Python Agent Review (`shared/agentScript.ts`)

**Good:**
- No external Python packages required, argument arrays for subprocess calls, `html.escape`, `textContent` instead of unsafe table `innerHTML`, `Host` header checks, token authentication, request body limits, bounded thread pools per host.

**Problems:**
- **Unbounded `SCANS`:** Completed scans are never removed.
- **No global scan concurrency limit:** Each scan starts `threading.Thread(...).start()`, allowing unbounded concurrent scans.
- **SNMP community stored in agent memory and returned in scan state:** `"snmp_community": snmp_comm` is returned in `/scan/<id>`. Store `"snmp_community": "••••"` in status objects and keep the actual value only in the worker context.
- **Python parser error handling is broad and silent:** Many `except Exception: return None` blocks hide malformed packet handling and hinder diagnostics.
- **`parse_ports()` does not cap total port count:** Many ranges can still create huge work.
- **Reports `"scapy"` despite not using Scapy:** Rename `"scapy"` trigger/method to `"arp"`.

---

## Database and Migration Review (`server/core/db/sqliteDriver.ts` & Migrations)

The database abstraction is useful and tests cover both native SQLite and WASM fallback.

**However:**
- WAL behavior needs explicit testing under real process concurrency, not just async calls in one process.
- Backup import replaces the database while services may still hold references or active scans may still be running.
- Restore should stop scheduler activity before replacing the database.
- Restore should invalidate all sessions.
- Restore should reinitialize repositories/services if the driver changes internal database handles.
- Many schema columns use unstructured `TEXT` (`role`, `state`, `severity`, `protocol`, `status`) without SQLite `CHECK` constraints, and heavy reliance on JSON columns will make querying/indexing painful as inventory grows.

---

## Testing Review

**What passed:**
- TypeScript typecheck: PASS
- Production frontend build: PASS
- Tests: 20 passed, 0 failed
- `npm audit`: 0 vulnerabilities

**What is missing:**
1. `npm start` production startup.
2. Hosted mode with `0.0.0.0`.
3. Attempt to disable authentication remotely.
4. Browser login flow.
5. Browser refresh/session behavior.
6. SSE reconnect.
7. Local agent memory cleanup.
8. Multiple simultaneous scan requests.
9. Scheduled scan overlap.
10. Large scan resource consumption.
11. Runtime schema validation.
12. Mobile/responsive behavior.
13. Export authorization.
14. Backup restore while scans are active.
15. Data isolation between multiple authenticated users.

---

## Maintainability Review

The largest source files are too large and mix business rules, API calls, state transitions, formatting, rendering, validation, and export behavior:

| File | Approximate size |
|---|---|
| `AssetDetailDrawer.tsx` | 63 KB |
| `TopologyCanvas.tsx` | 54 KB |
| `TopologyView.tsx` | 52 KB |
| `DiscoveryWizardSteps.tsx` | 52 KB |
| `AssetsView.tsx` | 41 KB |
| `AssetDossierPanel.tsx` | 39 KB |
| `PortTracerView.tsx` | 36 KB |
| `shared/agentScript.ts` | 34 KB |
| `ssh.parsers.ts` | 34 KB |
| `SettingsView.tsx` | 34 KB |

Recommended split pattern (do the same for discovery, settings, assets, and endpoint intelligence):

```text
TopologyView/
  TopologyView.tsx
  topologyFilters.ts
  topologySelectors.ts
  topologyExports.ts
  topologyPresets.ts
  useTopologyWorkspace.ts
  useDependencyMap.ts
```

---

## Documentation Review

The README is polished but overclaims in several places:
- `Node.js 20 LTS or 22 LTS` — `npm start` does not work.
- `Every /api/* route ... is protected` — only true while authentication is enabled, and the remote-binding check is incorrect.
- `Raw passwords, SNMP community strings ... are never returned` — the local agent returns `snmp_community` in scan state.
- `operates 100% offline` — optional Gemini integration is network-dependent, and hostname resolution/scanning can involve external DNS infrastructure.

Documentation should clearly distinguish: local standalone mode, hosted preview mode, remote LAN binding, optional Gemini mode, and security guarantees versus best-effort behavior.

---

## Priority Fix Plan

### Before any release
- [x] 1. Fix `npm start`.
- [x] 2. Fix `isRemoteBindActive()`.
- [ ] 3. Remove automatic `admin/admin`.
- [x] 4. Refuse remote startup with default credentials.
- [x] 5. Add production startup CI test.
- [x] 6. Add hosted-auth integration test.
- [x] 7. Add scan concurrency and resource limits.
- [x] 8. Remove raw SNMP community from local-agent scan responses.
- [x] 9. Add agent scan TTL cleanup.
- [x] 10. Explicitly protect every sensitive export route.

### Next iteration
- [x] 1. Add runtime request validation.
- [x] 2. Validate and bound every settings field.
- [x] 3. Add SSE reconnection.
- [x] 4. Add `Promise.allSettled()` data loading.
- [x] 5. Add API error classification.
- [x] 6. Split oversized frontend components.
- [x] 7. Lazy-load major views.
- [x] 8. Replace `document.write`.
- [x] 9. Remove `unsafe-eval` from CSP.
- [x] 10. Add browser/E2E tests.

### Later architectural improvements
- [x] 1. Replace memory-only session tokens with secure HTTP-only cookies.
- [x] 2. Introduce a real scan job queue.
- [x] 3. Add multi-user tenant/data isolation.
- [x] 4. Add structured audit logging.
- [x] 5. Add IPv6 support or explicitly reject it everywhere.
- [x] 6. Add schema validation at API boundaries.
- [x] 7. Add a formal database backup/restore lifecycle.
- [x] 8. Add metrics and operational health endpoints.

---

## Final Assessment

NetVOLT has a lot of real engineering in it. The collectors, parser tests, SQLite abstraction, topology work, vault encryption, and backend feature separation are substantially better than a typical generated prototype.

But the project currently suffers from a dangerous mismatch: it presents itself as a hardened enterprise network operations product while still behaving like a feature-rich local prototype.

The biggest problem is not that individual features are missing. The biggest problem is that the security and deployment foundation is not yet trustworthy:
- production start is broken,
- remote auth enforcement is flawed,
- default credentials are public,
- scan resource controls are insufficient,
- the agent retains sensitive state indefinitely,
- the frontend has no end-to-end verification.

Fix those issues before adding more topology features, AI features, or endpoint intelligence. The project does not need more functionality yet; it needs a reliable, bounded, secure execution model.
