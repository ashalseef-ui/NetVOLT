# Security Summary

**Reviewed Files**: 22
**Issues Resolved**: 1

### Issues Resolved
| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| Unsanitized HTML Rendering | `shared/agentScript.ts` | 688, 732 | The local LAN agent's embedded HTML control panel interpolated discovered device hostnames, MACs, vendors, and ports into `innerHTML` and server HTML templates without escaping. | Medium | Fixed | Escaped server-rendered values using Python `html.escape` and replaced `innerHTML` row construction with safe `document.createElement` + `textContent` DOM nodes. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| API Keys & Secrets | `server/features/ai-advisor/ai.gemini.ts`, `.env.example` | `GEMINI_API_KEY` stays strictly on the server via `process.env` and is never exposed to client bundles. |
| Credential Vault | `server/features/auth/vault.crypto.ts`, `server/features/credentials/credentials.routes.ts` | Saved SNMP/SSH/WinRM secrets are encrypted at rest with AES-256-GCM; `GET /api/credentials` returns strictly masked summaries. |
| Authentication & Sessions | `server/features/auth/auth.service.ts`, `src/shared/api/client.ts` | Passwords use salted `scrypt` with `timingSafeEqual`; bearer tokens are stored only in JS memory (never `localStorage`), SSE uses single-use 30-second tickets, and non-admin callers are blocked by `requireAdmin`. |
| Database Queries | `server/core/db/sqliteDriver.ts`, `server/features/*/*.repo.ts` | All SQLite queries use parameterized `.prepare(...).run/get/all` bindings; database restore validates SQLite header, integrity check, required schema tables, and admin presence. |
| Command & Network Safety | `server/features/discovery/collectors/nmap/nmap.collector.ts`, `server/features/discovery/collectors/udp/ssdp.parser.ts` | External binaries (`nmap`, `ping`, `traceroute`) use `execFile` without shell interpolation after strict target regex checks; UPnP description fetches enforce HTTP-only, RFC1918, and exact IP matching. |
| Resource Lifecycle & Leak Prevention | `src/features/discovery/LocalAgentCard.tsx`, `server/features/discovery/discovery.routes.ts`, `server/features/discovery/scan.coordinator.ts`, `server.ts` | Polling intervals clean up on unmount and errors, SSE streams detach listeners and keep-alive timers idempotently, UDP sockets guard send/close errors, scan state cleans up in `finally`, and `SIGINT`/`SIGTERM` shut down the scheduler and SQLite cleanly. |

## PoC Verification

### Unsanitized LAN Device Name in Local Agent Dashboard

#### Summary
| Field | Value |
|---|---|
| Issue Type | Unsanitized HTML Rendering |
| Impact | Medium |
| Affected File | `shared/agentScript.ts:732` |
| Test Scenario | A discovered LAN host returns a hostname payload `<img src=x onerror=window.__xss=1>` in `/scan/<id>` JSON results rendered by the Local Agent dashboard. |

#### How It Was Fixed
Removed `tbody.innerHTML` concatenation in the generated `netvolt_agent.py` page and replaced it with `document.createElement('tr')`, `document.createElement('td')`, and `td.textContent` assignments, alongside Python `html.escape(...)` for server-side template fields.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Poll response JSON arrives at `shared/agentScript.ts:723` containing `d.hostname = "<img src=x onerror=window.__xss=1>"`. | Device record enters render loop |
| 2 | Rendering reaches `shared/agentScript.ts:737-745` (`td.textContent = val == null ? '' : String(val)`). | Browser treats string strictly as inert text node |
| 3 | DOM updates via `tbody.appendChild(tr)` without HTML parsing. | **Handled Safely** |

#### Conclusion
**Fix Verified** - Discovered device strings are rendered exclusively via `textContent` and `html.escape`, preventing script execution from hostile LAN responder names.
