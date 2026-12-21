# PeerHost Admin Console — Design Plan

Written before UI implementation following the mandatory two-pass design discipline in `.agents/skills/frontend-design/SKILL.md`, aligned with board specifications `#110`, `#111`, `#113`, and `#115`.

## Subject Matter Grounding

- **Product:** PeerHost Coordinator Server Admin Console (`/admin/*`), served as static assets directly from FastAPI on a constrained 512 MB–1 GB VPS with zero extra daemon RAM.
- **Domain & vernacular:** Turn-based peer hosting of a single canonical Minecraft **World**. Operators manage an exclusive **Lease Lock** held by one active **Host**, monotonic **Host Epoch** fencing, **Anvil** region chunk delta **Snapshots**, **Standby** failover election, coordinated **Handoff** transitions, **Gate** proxy and **PicoLimbo** holding state, server **Mods & plugins**, player JSON lists, **Sync Policy** rules, and live console output.
- **Audience:** A self-hosting community operator checking system health in seconds or executing high-stakes single-world actions (handoff, revision restore, lock release, live file edit).
- **Primary job:** Calm, unambiguous situational awareness paired with deliberate, reversible, mistake-proof control surfaces.

---

## Pass 1 — Compact Token & Layout Plan

### 1. Color System (Verified WCAG 2.1 AA/AAA)

Core base palette (4 stepped neutral surfaces + 3 ink levels + precision cobalt accent):

| Role | Light Hex | Dark Hex | Surface Step / Purpose |
|---|---|---|---|
| `--bg-canvas` | `#F6F7F9` | `#0C0E12` | Viewport background and slim left navigation rail |
| `--bg-surface` | `#FFFFFF` | `#13161C` | Primary panels, data tables, dialogs, drawers |
| `--bg-subtle` | `#ECEFF3` | `#1B1F28` | Table headers, hover rows, input fields |
| `--bg-sunken` | `#E3E7ED` | `#232834` | Active table rows, segmented control tracks |
| `--fg-primary` | `#111318` | `#F3F5F8` | Primary ink, headlines, tabular KPI readouts (AAA >= 13.5:1) |
| `--fg-secondary` | `#3C424D` | `#C3C9D4` | Body descriptions, secondary cell values (AAA >= 8.76:1) |
| `--fg-muted` | `#575F6D` | `#949DAB` | Column headers, timestamps, field hints (AA/AAA >= 5.19:1) |
| `--cta-bg` / `--cta-fg` | `#14171F` / `#FFFFFF` | `#EFF2F6` / `#0C0E12` | Primary monochrome ink action buttons (AAA >= 17.2:1) |
| `--accent` / `--accent-fg` | `#1750B5` / `#FFFFFF` | `#69A5FF` / `#071224` | Precision cobalt links, active nav mark, focus ring, CPU stroke (AAA >= 7.27:1) |

Operational semantic pairs (all >= 6.37:1 fg-on-solid and >= 7.17:1 text-on-soft):

- **Healthy (`--ok-*`):** `#116944` / `#E6F4ED` / `#0E5839` (light), `#38C78B` / `#102B20` / `#5CD6A3` (dark)
- **Warning (`--warn-*`):** `#8A4B08` / `#FDF2E2` / `#753F06` (light), `#E8A63C` / `#2E210C` / `#F2BE63` (dark)
- **Danger (`--danger-*`):** `#B4231E` / `#FDECEC` / `#9A1D18` (light), `#F26B63` / `#331414` / `#F99A94` (dark)
- **Info (`--info-*`):** `#0E6082` / `#E7F3F8` / `#0B4F6C` (light), `#54B8E0` / `#102733` / `#7BCBE9` (dark)
- **Console surface:** `#11141A` / `#E6EAF0` / `#959FAE` (light), `#090B0E` / `#E6EAF0` / `#959FAE` (dark)
- **Borders:** `--border-divider` (`#DCE1E8` / `#262C38`, hairline inner rules), `--border-control` (`#7D8592` / `#666F7E`, >= 3.23:1 AA-UI control outlines), `--border-strong` (`#5F6775` / `#828C9C`, active/hover borders).

### 2. Typography (Self-Hosted System Stacks — Zero CDN Requests)

- **Sans (`--font-sans`):** `"Inter", -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", system-ui, sans-serif` — all UI navigation, headings, prose, labels, and tables.
- **Mono (`--font-mono`):** `"JetBrains Mono", ui-monospace, "SF Mono", "Cascadia Mono", Consolas, monospace` — file paths, blake3 digests, console output, inline code editor, IP/CIDR entries, and `.env` variable names only (never used for small generic UI labels).
- **Scale:** `12px/16px` caption, `13px/18px` table cell and compact control, `14px/20px` body copy (`max-width: 72ch`), `16px/22px` section heading (`600`), `20px/26px` page title (`600`, `-0.015em`), `24px/30px` KPI figure (`600`, `-0.02em`).
- **Numeric alignment:** `font-variant-numeric: tabular-nums` on every metric, byte count, latency, epoch, revision, rank score, and timestamp.
- **Copy rules:** Strict sentence case everywhere, active-voice buttons and matching toast confirmations, zero emojis, zero trailing arrow glyphs on links or buttons, zero middle-dot meta strings, zero accented single words inside headings.

### 3. Layout Concepts & Alignment

All primary content is **left-aligned** inside a `1280px` max-width workspace (`24px` desktop padding, `16px` mobile padding). Numeric table columns are right-aligned (`text-align: right; tabular-nums`).

**Shell (Desktop >= 960px):** Fixed `224px` quiet left sidebar on `--bg-canvas` separated by a single 1px vertical hairline from the scrolling main workspace.

```text
+---------------+-------------------------------------------------------------+
| PeerHost      | Page title                                  [Primary action]|
| Host: node-a  | Concise one-line description (< 72ch)                       |
|               |                                                             |
| [Jump  Ctrl K]| +---------------------------------------------------------+ |
|               | | Live Lease Lock status strip (Host | Epoch | Lag | CTA) | |
| Overview      | +---------------------------------------------------------+ |
| Host failover |                                                             |
| Snapshots     | +-------------+-------------+-------------+---------------+ |
| Files         | | CPU   18.4% | RAM   41.2% | Disk  62.0% | Delta   91.4% | |
| Mods plugins  | | [sparkline] | [sparkline] | [sparkline] | [sparkline]   | |
| Players       | +-------------+-------------+-------------+---------------+ |
| Settings      |                                                             |
| Console logs  | +-----------------------------------+ +-------------------+ |
|               | | Standby election leaderboard      | | Recent events     | |
| ------------- | | #1 node-a  [stacked score bar]    | | 10:41 snapshot    | |
| SSE: Live     | | #2 node-b  [stacked score bar]    | | 10:39 claimed     | |
| EN/VI  Theme  | | #3 node-c  [stacked score bar]    | | 10:32 ranked      | |
| Sign out      | +-----------------------------------+ +-------------------+ |
+---------------+-------------------------------------------------------------+
```

**Mobile (< 960px):** `48px` flat top bar with menu button, PeerHost wordmark, live status dot, and `Ctrl+K` quick-jump button; navigation opens as a `260px` slide-over drawer.

**Files + Inline Editor:** Full-width drag-and-drop table canvas; opening a text file slides a `min(760px, 94vw)` panel from the right with a synchronized monospace line-number gutter and inline JSON/YAML/TOML/properties validation banner.

**Handoff FSM (Host & failover view):** Dedicated 6-step horizontal sequence rail (`Idle`, `Draining`, `Flushing`, `Promoting`, `Transferring`, `Complete`) — genuinely sequential state steps carrying `01`–`06` indices because it represents an ordered state machine.

**Sign-In View:** Quiet centered flat sheet (`max-width: 400px`, `14px` radius, `1px solid var(--border-control)`) on `--bg-canvas` with PeerHost geometric mark, plain left-aligned heading, `PEERHOST_ADMIN_KEY` password input with visibility toggle, and monochrome ink `Sign in` button.

### 4. Visual Hierarchy & Motion Principles

- **Radii encode hierarchy:** `0px` inner table/ledger dividers, `6px` buttons/inputs/pills/nav rows, `10px` surface panels, `14px` modals/drawers/command palette.
- **Flat depth without blur or shadows:** Zero drop shadows, zero neon gradients, zero glassmorphism. Contrast comes strictly from surface steps and crisp 1px hairlines.
- **One point of boldness:** The full-width operational Lease Lock strip (on Overview) and its paired 6-step Handoff rail (on Host & failover) carry the interface's distinctive structural rhythm — quiet mechanical precision inspired by flight dispatch strips and rack status displays.
- **Apple-standard motion:** `--ease-out: cubic-bezier(0.22, 1, 0.36, 1)`, `--ease-io: cubic-bezier(0.4, 0, 0.2, 1)`, `140ms` tactile press (`scale(0.985)`), `220ms` view transition, `280ms` overlay drawer/modal reveal, subtle linear shimmer solely on active upload or handoff progress, one restrained view mount transition, and complete `@media (prefers-reduced-motion: reduce)` disable.
- **Strict CSP compliance:** Zero inline `style=` attributes anywhere in HTML or TSX; all dynamic meter widths use native `<progress value max>` or inline SVG `<rect width>` geometry.

---

## Pass 2 — Critique & Revision Against Generic Defaults

Reviewing Pass 1 against common AI-generated dashboard tells from `SKILL.md`:

1. **Rejected uniform 4-card SaaS hero grid:**
   - *Before:* Pass 1 draft initially risked rendering 4 separate floating KPI cards with identical `10px` radius and pastel icon badges at the top of Overview.
   - *Revision:* Replaced with a two-tier asymmetric header: (1) a full-width live Lease Lock status strip dividing Host identity, monotonic `host_epoch`, heartbeat lag, online players, and latest `rev` using `0px` internal vertical hairline dividers, anchored by the monochrome ink `Hand off host` button; (2) a single contiguous hairline-divided 4-column telemetry ledger (`CPU`, `Memory`, `Disk`, `Delta saved`) where each cell displays a direct tabular figure and a low-contrast inline SVG sparkline with zero floating icon badges.
   - *Why:* Matches the real operator mental model ("who owns the World right now?") before showing resource trends, and eliminates repetitive card-kit clutter.

2. **Removed redundant top header bar on desktop (Chanel rule):**
   - *Before:* Standard admin layouts stack a persistent `56px` top search/breadcrumb bar above every page header, eating vertical space on 768p–900p screens.
   - *Revision:* Collapsed desktop chrome strictly into the `224px` left rail (hosting brand mark, live Host indicator, quick-jump `Ctrl+K` button, 8 nav routes, SSE stream state, EN/VI toggle, theme toggle, and Sign out). Each view renders its own crisp heading and contextual primary action right at the top of the canvas.
   - *Why:* Gives dense operational views (Files, Snapshots, Console logs) ~56px more working height and removes one layer of unnecessary framing.

3. **Eliminated typographic tells:**
   - *Before:* Easy temptation to put tracked-out ALL-CAPS eyebrows (`LIVE TELEMETRY`), middle-dot joiners (`rev 42 · epoch 8 · 12ms`), monospace micro-labels, and trailing arrow glyphs (`Restore ->`).
   - *Revision:* Every section title, table header, pill, and field label uses sentence case in `--font-sans`. Metadata cells use grid spacing or hairline dividers, never middle dots. Only true technical identifiers (paths, hashes, commands, IPs, console lines, `.env` keys) use `--font-mono`. Buttons use plain active verbs (`Hand off host`, `Restore revision`, `Release lock`, `Upload JAR`, `Save file`).

4. **Eliminated scattered motion & hover lifts:**
   - *Before:* Generic dashboards animate every card on scroll and lift cards `translateY(-2px)` on hover.
   - *Revision:* Panels stay firmly grounded on hover. Only interactive controls (`button`, clickable rows, toggles) respond with `140ms` surface/border transitions and `scale(0.985)` active press. View swaps run a single restrained `220ms` opacity + `4px` settle reveal.

5. **Eliminated inline `style=` attributes for strict `style-src 'self'` CSP:**
   - *Before:* React/Preact dashboards commonly use `style={{ width: `${pct}%` }}` for progress bars and breakdown meters.
   - *Revision:* All upload bars and quota meters use native `<progress value max>`. Standby score breakdown bars (`freshness`, `rtt`, `upload`, `ram`, `stability`) and telemetry sparklines render via inline `<svg>` attributes (`x`, `width`, `points`) with CSS token classes. Editor line-number scrolling syncs via DOM `.scrollTop` property only.

6. **Eliminated emojis and decorative iconography:**
   - *Revision:* All icons live in a single curated monochrome inline SVG module (`src/components/Icons.tsx`, `24x24` viewBox, `1.5px` stroke, `currentColor`). An automated check in `scripts/verify-design.mjs` enforces `0` Unicode emojis across all source files.

---

## Pass 3 — Apple HIG Review & Operator Dashboard Refinements

Audited against `.agents/skills/apple-design/` (`design-principles.md`, `accessibility.md`, `layout.md`, `typography.md`, `color.md`, `writing.md`, `charting-data.md`, `charts.md`, `sidebars.md`, `lists-and-tables.md`, `feedback.md`):

1. **Sidebar hierarchy & integrated passive status (`sidebars.md`, `feedback.md`):**
   - Grouped the 8 routes into 3 clear 2-level sections (`Operations`, `World`, `System`), elevated live Active Host + SSE status to a top sidebar status pill, and added passive count/alert badges on navigation items (online players, active/aborted handoff, reclaimable orphan blobs, console errors).
2. **Interactive HIG-compliant pure-SVG charts (`charting-data.md`, `charts.md`):**
   - Added `ResourceTrendChart` on Overview (fixed 0%/50%/100% Y-axis gridlines, distinct solid/dashed/dotted series strokes so color is never the sole carrier, full-plot pointer and Left/Right keyboard scrubbing, live Current/Avg/Peak readout).
   - Added `StorageBreakdownBar` + `Access & proxy` panel on Overview (World files, Snapshot blobs, Reclaimable orphans with direct cleanup action, copyable public Game address, Proxy/Limbo/Tunnel health, Coordinator uptime, Lease remaining countdown, and active Handoff banner).
   - Added `SnapshotTransferChart` on Snapshots comparing uploaded delta bytes vs full raw world size across the latest 20 revisions, plus kind/search filters.
   - Added 1px visual separation gaps (`charts.md`) and numeric score tooltips on `ScoreBreakdownBar`, plus area fills and endpoint markers on `Sparkline`.
3. **Complete operator telemetry & table ergonomics (`lists-and-tables.md`, `feedback.md`):**
   - Exposed `Upload Mbps`, `Free RAM`, and `Free Disk` peer hardware columns on Standby leaderboards, localized `Standby mode` badges, added sort direction icons (`aria-sort`) and unsaved-changes close confirmation on Files, added search filter + `Source`/`Created` columns on Players, exposed `AuditEntry.detail` + search on Audit log, and added progressive disclosure for the sample `.env` snippet on Settings.
4. **Canonical EN/VI terminology & accessibility floor (`writing.md`, `accessibility.md`):**
   - Aligned Vietnamese terms with `GLOSSARY.md` and `README.vi.md`, shortened verbose subtitles, localized SSE event labels, file sync policies, snapshot kinds, audit results, and read-only `.env` descriptions, raised compact mobile hit targets to 40-44px, and extended warning/error toast duration to 8s.

---

## Pass 4 — Full-Spectrum Multi-Device Responsive Adaptation (`layout.md`)

Eliminated the fixed `1280px` left-aligned canvas cap and hardcoded `460px` console box height that left empty canvas on QHD/4K monitors while composing large screens purposefully instead of blindly stretching single-column rows:

1. **Balanced centered workspace guide (`--content-max: 1640px`, `margin-inline: auto`):**
   - Full-width fluid from `375px` mobile through `1920px` Full HD (`98%` fill), and symmetrically centered at `1640px` on `2560×1440` QHD and `3840×2160` 4K so tables, charts, and labels preserve comfortable scanning proximity instead of stretching across `2250px+`.
   - Made `.main-area`, `.view-stage-fill`, `.console-panel`, and `.console-box` flex-fill `100dvh` (`max-height: calc(100dvh - 230px)` desktop, `calc(100dvh - 285px)` compact) so live console logs adapt proportionally from iPhone SE (`375×667`) to QHD (`2560×1440`).
2. **Purpose-built large-screen composition (Apple HIG size classes):**
   - **Wide / Full HD / 2K / 4K (`>= 1720px` Overview bento, `>= 1440px` Settings):**
     - `Overview` composes a 3-column pro cockpit (`"trend trend storage"` over `"standby access events"`), pairing `ResourceTrendChart` (`~1102×212px`) beside `StorageBreakdownBar` (`~438px`) and placing `Standby` (`~738px`), `Connection` (`~364px`, `2×2` KV), and `Recent events` (`~438px`) in one balanced row — fitting the entire Overview above the fold with zero stretched ribbons.
     - `Settings` places `World & JVM` + `Tunnel & Proxy` alongside `Sync & Quotas` in a symmetrical 2-column `.settings-grid` with 2-column `.form-grid` inside each card (ergonomic `~350px` fields, zero orphan cells).
     - `Failover` Active Lease Lock renders a symmetrical `4×2` `.kv-grid-4` metadata grid (`2×4` on tablet/phone).
   - **Narrow desktop / iPad Landscape (`<= 1240px` / `<= 1080px`):** Symmetrical `3×2` `.lease-strip` (5 metrics + CTA in slot 6), `2×2` `.kpi-ledger`, `3×2` `.fsm-rail`, and stacked `.overview-bento` / `.split-even` panels so 7–11 column tables never crush.
   - **Tablet Portrait (`<= 959px`):** `52px` safe-area-aware topbar (`env(safe-area-inset-*)`) with `44×44px` hit targets, `min(280px, 84vw)` slide-over drawer, touch-momentum scroll on tables/charts/tabs.
   - **Compact phone (`<= 640px` / `<= 540px` / `<= 480px`):** Smart 2-column `.lease-strip` (full-width Host row + `2×2` metrics + full-width CTA), `1`-column `.kpi-ledger`, `2×3` `.fsm-rail`, scrollbar-free `.tab-strip` fitting all 3 Console tabs cleanly, and 2-row full-width `.console-line` layout.
3. **1:1 `ResizeObserver` SVG chart scaling (strict CSP):**
   - `ResourceTrendChart` (`212px` height) and `SnapshotTransferChart` (`168px` height) observe container pixel width via a state callback ref so SVG `viewBox` width always renders 1:1 with zero text distortion, zero letterboxing, and smooth horizontal scrolling below `520px`.


