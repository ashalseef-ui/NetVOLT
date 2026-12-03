# NetVOLT Visual Recommended Direction

**Product:** NetVOLT — self-hosted network discovery, topology mapping, endpoint intelligence and CMDB  
**Document type:** Visual / UX direction and implementation handoff  
**Prepared:** December 2026  
**Status:** Recommended direction; core command-center foundation implemented in the repository

## Executive summary

NetVOLT should feel like a calm, high-signal network operations cockpit rather than a collection of administrative forms. The product’s strongest differentiator is not a single table or scan button; it is the ability to turn live network evidence into a trustworthy operational picture. The interface should therefore lead users from orientation to investigation to action, with the topology and asset context always close at hand.

The recommended direction is a dark-first, graphical operations workspace with a bright cyan interaction accent, restrained semantic colors, compact data-dense typography, and progressive disclosure. The goal is to make the product feel modern and intuitive without hiding the technical detail that network and infrastructure operators need.

The repository already contains the first implementation of this direction: a command-center Overview screen, grouped navigation, dark-first shell, topology pulse preview, attention-required panel, responsive header actions, and quick operational shortcuts. This document defines the complete visual language and the next steps needed to make the experience a 10/10 across every view.

## 1. Product experience north star

### The one-sentence promise

> From “What is happening on my network?” to “What should I do next?” in under 30 seconds.

### Primary user outcomes

1. **Orient quickly:** understand fleet health, reachability, recent drift and topology coverage at a glance.
2. **Investigate visually:** move from a signal to an asset, relationship, port, endpoint process or rack location without losing context.
3. **Act safely:** launch scans, configure credentials, inspect impact and change operational settings with clear guardrails.
4. **Prove what happened:** use timeline, reports, exports and audit context to explain changes to others.

### Experience architecture

![NetVOLT experience architecture](https://private-us-east-1.manuscdn.com/sessionFile/nzeAhmrYsz2WqoJMgejwMn/sandbox/LTi5f75UamOEoThYgVN1eS-images_1796303618054_na1fn_L2hvbWUvdWJ1bnR1L3Jldmlldy1OZXRWT0xUL2RvY3MvbmV0dm9sdC1leHBlcmllbmNlLW1hcA.png?Policy=eyJTdGF0ZW1lbnQiOlt7IlJlc291cmNlIjoiaHR0cHM6Ly9wcml2YXRlLXVzLWVhc3QtMS5tYW51c2Nkbi5jb20vc2Vzc2lvbkZpbGUvbnplQWhtcllzejJXcW9KTWdlandNbi9zYW5kYm94L0xUaTVmNzVVYW1PRW9UaFlnVk4xZVMtaW1hZ2VzXzE3OTYzMDM2MTgwNTRfbmExZm5fTDJodmJXVXZkV0oxYm5SMUwzSmxkbWxsZHkxT1pYUldUMHhVTDJSdlkzTXZibVYwZG05c2RDMWxlSEJsY21sbGJtTmxMVzFoY0EucG5nIiwiQ29uZGl0aW9uIjp7IkRhdGVMZXNzVGhhbiI6eyJBV1M6RXBvY2hUaW1lIjoxNzk4NzYxNjAwfX19XX0_&Key-Pair-Id=K2QY5QTL8JSY6C&Signature=MEUCIQCM0MLtlfGEHIF7UBo2-qwXXaZvYdNjq1O9BmPL63vWaAIgIxtQW32~Lo~oFCiJbgwLmzywDQ~-IwI0xPGbML-Cx6k_)

The navigation model follows four modes:

- **Orient:** Command Center
- **Discover:** Discovery & Scheduler
- **Investigate:** Topology, Tracer, Assets and Endpoint Intelligence
- **Operate:** CMDB, Credentials, Reports and Backup

## 2. Visual language

### Color system

| Token | Recommended value | Usage |
|---|---|---|
| Canvas | `#07111F` | Main application background |
| Surface | `#0D1B2A` | Cards, panels and drawers |
| Elevated surface | `#12263A` | Hover, focused and raised surfaces |
| Primary text | `#F8FAFC` | Headings and key values |
| Secondary text | `#94A3B8` | Supporting labels and metadata |
| Subtle border | `rgba(255,255,255,.08)` | Panel separation without heavy boxes |
| Cyan accent | `#22D3EE` | Primary actions, selected routes, active graph elements |
| Success | `#34D399` | Reachable, healthy, completed |
| Warning | `#FBBF24` | Drift, degraded state, attention |
| Critical | `#FB7185` | Outage, security concern, destructive action |
| Violet | `#A78BFA` | Intelligence, analysis and derived insight |

Use semantic colors sparingly. Cyan should communicate “interactive and selected,” not “everything is important.” Red should never be used as decoration.

### Typography

- **UI font:** Plus Jakarta Sans, with system fallback.
- **Data font:** JetBrains Mono for IP addresses, MAC addresses, ports, counts, timestamps and identifiers.
- **Hierarchy:** large numeric values for health KPIs; concise sentence-case labels; uppercase tracking only for small section labels.
- **Readability:** never rely on color alone; pair state color with a label, icon or shape.

### Shape and depth

- Use 12–16px radii for cards and controls; 24px for hero surfaces.
- Prefer thin translucent borders over heavy shadows.
- Use elevation to indicate interaction: base surface → hover surface → drawer/modal.
- Keep decoration purposeful: network lines, grid fields and glows should reinforce the network-operations metaphor.

## 3. Shell and navigation

### Sidebar

The sidebar should remain persistent on desktop and collapse to an icon rail when horizontal space is limited.

Recommended structure:

- **Workspace:** Command Center, Topology Map, Port & MAC Tracer
- **Inventory:** Asset Inventory, Endpoint Intelligence, Software & Licenses, CMDB & Racks
- **Operations:** Discovery & Scheduler, Credentials Vault, Reports & Backup

The active item uses a cyan inset bar and low-opacity cyan surface. A small Collector Online status block communicates whether the local inventory engine is available. The alert count should live beside Reports rather than being hidden in a separate notification center.

### Top bar

The top bar should provide:

- Current workspace and breadcrumb
- Global search / command palette affordance
- Theme control
- Export bundle action
- Prominent Launch Scan action
- Compact sign-out control

On mobile, hide secondary labels but preserve tooltips, accessible names and the primary scan action.

### Global command palette

Recommended shortcut: `Ctrl/Cmd + K`.

Search across:

- Hostname, IP, MAC and asset tag
- Port number and service name
- Scan target and schedule
- CMDB site, rack and location
- Report and change-event summary

Results should be grouped by type and show a small metadata line. Selecting a result should route to the relevant view and open the matching drawer or detail state.

## 4. Command Center dashboard

The command center is the default landing view and should answer five questions:

1. How healthy is the fleet?
2. What changed recently?
3. What needs attention?
4. What is connected to what?
5. What is the next useful action?

### Recommended layout

1. **Hero / status strip:** “See your infrastructure clearly” with current collector status and primary actions.
2. **KPI row:** Managed Assets, Infrastructure Nodes, Open Services, Attention Required.
3. **Topology Pulse:** compact graphical map with online/offline states, relationship lines and an Explore Map action.
4. **Attention Required:** recent critical, warning and informational events with direct navigation.
5. **Quick Actions:** Trace a Device, Review Drift, Vault Profiles, Open CMDB.
6. **Local Network:** detected interfaces, runtime mode and one-click scan actions.
7. **Coverage Snapshot:** reachable percentage, topology mapped percentage and latest activity.

### Empty state

The empty state should not look like a failure. It should look like a guided beginning:

- Explain that NetVOLT uses live data only and does not generate sample inventory.
- Provide one primary action: Launch Discovery Scan.
- Provide one secondary action: Configure Credentials.
- Show a three-step visual: Detect interface → Scan target → Build inventory.

## 5. Topology-first investigation

Topology is the product’s visual anchor. The full topology view should provide a canvas plus a context panel, not just a graph.

### Canvas recommendations

- Pan and zoom with visible controls and keyboard support.
- Fit-to-view and reset-layout actions.
- Filter by role, site, lifecycle state, scan source and health.
- Toggle relationship types: LLDP, CDP, FDB, gateway and inferred links.
- Use stable positions where possible so repeated visits do not feel disorienting.
- Use animated or dashed styling only for stale or inferred relationships.
- Show a mini-map for large environments.

### Node language

- Node shape communicates category; color communicates health or role.
- A small status dot communicates reachability.
- Hover shows hostname, IP, role and last seen.
- Click opens the Asset Detail Drawer without leaving the map.
- Multi-select supports impact analysis and batch filtering, not destructive batch actions.

### Edge language

- Solid cyan: observed relationship.
- Dashed slate: stale or inferred relationship.
- Amber: relationship with a warning or mismatch.
- Rose: broken, unreachable or impacted relationship.

## 6. Asset Detail Drawer

The drawer is the bridge between overview and deep inventory. It should open from the topology map, asset list, change event, tracer result and endpoint intelligence panels.

### Drawer header

- Hostname and role icon
- Reachability badge
- IP, MAC and asset tag
- Last seen and source
- Actions: Trace, Scan Again, Add Note, Open Full Record

### Drawer tabs

1. **Summary:** health, identity, location, uptime and key metrics.
2. **Interfaces:** NICs, switchport evidence, VLAN and link context.
3. **Services:** open ports, banners, TLS metadata and industrial protocols.
4. **Changes:** chronological hardware, software, firmware and port drift.
5. **Dependencies:** inbound and outbound endpoint relationships.
6. **CMDB:** site, rack, U position, owner and lifecycle details.

Keep the drawer narrow enough to preserve the underlying topology context. Use a full page only for long-form audit and editing tasks.

## 7. Guided Discovery experience

Discovery should be a wizard-like workflow with a live status rail, not a flat form.

### Step 1 — Choose intent

Presets:

- Fast host discovery
- Infrastructure mapping
- Endpoint audit
- Industrial / OT sweep
- Custom scan

Each preset should explain what it collects, approximate intensity and required credentials.

### Step 2 — Choose targets

Support local interface suggestions, saved subnets, CIDR input and explicit target lists. Show estimated host count and a clear large-scan warning based on server-side limits.

### Step 3 — Choose depth

Use progressive options for ICMP, ports, SNMP, SSH, WinRM, Nmap and industrial probes. Advanced options should be collapsed by default.

### Step 4 — Review and launch

Show a plain-language summary:

- Targets
- Estimated hosts
- Probe families
- Credential profiles
- Concurrency and limits
- Expected output

### Live scan state

During a scan, show a persistent progress panel with discovered count, reachable count, current phase, recent findings and a safe Cancel action. Completed scans should offer direct links to topology, assets and change events.

## 8. Visual MAC / Port Tracer

The tracer should feel like a path investigation tool.

### Input

Accept MAC, IP, hostname, asset tag or port. Support paste-friendly normalization and recent searches.

### Results

Use a left-to-right path:

`Endpoint → Access switch → Uplink / trunk → Distribution → Gateway`

Each hop should show:

- Device name and IP
- Interface and description
- VLAN / bridge context
- Evidence source and timestamp
- Confidence or inferred status

Make trunk links visually distinct. Explain when a result is incomplete rather than presenting an inferred path as fact.

## 9. Endpoint Intelligence

Endpoint Intelligence should turn dense telemetry into decision support.

Recommended modules:

- **Golden Twin Drift:** peer clusters, baseline, outliers and remediation candidates.
- **Dependency Map:** process-to-peer relationships and listening-port dependents.
- **Patch Simulator:** upgrade scenario, compatibility conflicts and blast radius.
- **Ghost Software Hunter:** portable runtimes, unmanaged binaries and non-installer tasks.

Each module needs a “why this matters” summary before the technical table. Use charts for distributions and dependency counts, with the raw evidence one click away.

## 10. CMDB and rack visualization

CMDB should not be only a form editor. Give sites, rooms and racks a visual hierarchy.

- Site cards show asset count, health, criticality and last scan.
- Rack view uses a vertical U-space with device blocks sized by rack height.
- Hover shows owner, model, serial and power/network context.
- Impact mode highlights downstream devices and circuits when a switch or link fails.
- Planned and decommissioned devices remain visible but visually muted.

## 11. Interaction and accessibility standards

- Every interactive element must have a visible focus state.
- Every icon-only button must have an accessible name and tooltip.
- Keyboard navigation must reach the sidebar, top bar, drawers, dialogs and graph controls.
- Do not use color as the only signal for health or severity.
- Respect `prefers-reduced-motion` and avoid essential information in animation.
- Keep contrast at WCAG AA or better for body text and controls.
- Confirm destructive operations; do not confirm reversible navigation.
- Make loading, empty and error states explicit and actionable.

## 12. Responsive behavior

### Desktop (1200px+)

Persistent sidebar, topology canvas with context drawer, four-column KPI row and two-column dashboard panels.

### Tablet (768–1199px)

Collapsible sidebar, two-column KPI row, drawer overlays the canvas, compact top-bar labels.

### Mobile (<768px)

Icon rail or bottom navigation for primary modes, one-column dashboard, full-screen asset drawer, sticky Launch Scan action, horizontally scrollable evidence tables with preserved headers.

Do not simply shrink the desktop graph. On mobile, use a focused path view, list-first topology results and a dedicated filter sheet.

## 13. Motion and feedback

Motion should explain state changes, not decorate the interface.

- 150–220ms for hover, selection and drawer transitions.
- Gentle pulse only for live collector or active scan state.
- Use a short highlight when a node or event is selected from another panel.
- Avoid continuously moving graph elements; stability is more valuable than spectacle.
- Keep reduced-motion support enabled globally.

## 14. Security-aware UX

The visual design must reinforce the product’s security model:

- Clearly label viewer versus administrator capabilities.
- Show when a scan requires credentials and what data will be collected.
- Make the vault protection mode visible without exposing secrets.
- Warn when running in cloud/container mode and explain local bundle workflow.
- Keep server-side scan bounds visible as operational policy, not just a client-side setting.
- Label unauthenticated TLS certificate inspection separately from trusted transport.
- Never display raw credentials in drawers, exports or search results.

## 15. Implementation roadmap

### Phase 1 — Foundation (implemented)

- Dark-first visual tokens
- Redesigned sidebar and top bar
- Command Center landing screen
- KPI cards and attention panel
- Topology pulse preview
- Responsive action hierarchy

### Phase 2 — Investigation workflows

- Asset Detail Drawer connected to inventory and topology
- Topology filters, mini-map and stable node layout
- Visual MAC / Port Tracer path presentation
- Global command palette and saved filters

### Phase 3 — Guided operations

- Discovery wizard with intent presets
- Live scan progress and result handoff
- Credential profile context and safe scan review
- Empty, loading, error and permission states across every view

### Phase 4 — Infrastructure intelligence

- Graphical CMDB sites and racks
- Endpoint intelligence charts and dependency diagrams
- Impact analysis mode
- Report builder with saved views and export presets

### Phase 5 — Quality bar

- Accessibility audit and keyboard-only pass
- Responsive QA at desktop, tablet and mobile breakpoints
- Visual regression screenshots for all primary routes
- Performance review for large topology graphs and long asset inventories
- Product analytics limited to local, privacy-respecting operational telemetry if desired

## 16. Definition of “10/10”

NetVOLT reaches the intended bar when a new operator can:

- Understand current network health in 10 seconds.
- Start a safe, correctly scoped discovery scan in under 60 seconds.
- Find a device from IP, MAC or hostname in under 15 seconds.
- Trace a switchport path without reading raw logs.
- See why an alert matters and open the underlying evidence.
- Navigate from topology to asset, endpoint intelligence and CMDB context without losing place.
- Complete core tasks with keyboard navigation and on a tablet-sized screen.
- Trust that permission, credential and transport state is visible before an action executes.

## Appendix A — Current implementation mapping

| Direction item | Repository implementation |
|---|---|
| Dark-first shell | `src/index.css`, `src/components/layout/Sidebar.tsx`, `src/components/layout/TopBar.tsx` |
| Command Center | `src/views/OverviewView.tsx` |
| Default landing route | `src/App.tsx` now starts at `overview` |
| Topology experience | `src/components/topology/TopologyCanvas.tsx`, `src/views/TopologyView.tsx` |
| Discovery workflow | `src/views/DiscoveryView.tsx` |
| Asset inventory | `src/views/AssetsView.tsx`, asset dossier components |
| Endpoint intelligence | `src/views/EndpointIntelView.tsx` and `src/views/endpointIntel/` |
| CMDB | `src/views/CmdbView.tsx` |
| Security foundation | `server.ts`, `server/routes/authRoutes.ts`, `server/security/vaultCrypto.ts`, collector and ops repository changes |

## Appendix B — Handoff checklist

- [ ] Validate the new shell at desktop, tablet and mobile widths.
- [ ] Connect topology node selection to the Asset Detail Drawer.
- [ ] Add command palette search with keyboard shortcut.
- [ ] Add loading, error and permission states to every primary view.
- [ ] Add visual regression screenshots for the command center and topology.
- [ ] Run `npm run lint`, `npm test`, `npm run build` and `git diff --check` before each release.
- [ ] Keep security fixes and UI changes in separate commits for future releases when practical.
