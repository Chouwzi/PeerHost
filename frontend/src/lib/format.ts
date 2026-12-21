import type { IncomingSseEvent } from "../api/sse";
import type { FilePolicyKind, SseEventName, StandbyMode } from "../api/types";
import { sanitizeLogLine } from "./ansi";
import type { I18nKey, Locale } from "./i18n";

export function formatBytes(bytes: number | null | undefined, decimals = 1): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return "-";
  if (bytes === 0) return "0 B";
  const sign = bytes < 0 ? "-" : "";
  const abs = Math.abs(bytes);
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  const idx = Math.min(Math.floor(Math.log(abs) / Math.log(1024)), units.length - 1);
  const val = abs / 1024 ** idx;
  const fixed = idx === 0 ? String(Math.round(val)) : val.toFixed(val >= 100 ? 0 : decimals);
  return `${sign}${fixed} ${units[idx]}`;
}

export function formatMb(mb: number | null | undefined): string {
  if (mb === null || mb === undefined || !Number.isFinite(mb)) return "-";
  if (mb >= 1024) return `${(mb / 1024).toFixed(1)} GiB`;
  return `${Math.round(mb)} MiB`;
}

export function formatMbps(mbps: number | null | undefined): string {
  if (mbps === null || mbps === undefined || !Number.isFinite(mbps)) return "-";
  return `${mbps >= 100 ? mbps.toFixed(0) : mbps.toFixed(1)} Mbps`;
}

export function formatPercent(value: number | null | undefined, decimals = 1): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return "-";
  const clamped = Math.max(0, Math.min(100, value));
  return `${clamped.toFixed(decimals)}%`;
}

export function formatRatio(ratio: number | null | undefined): string {
  if (ratio === null || ratio === undefined || !Number.isFinite(ratio)) return "-";
  const pct = ratio <= 1 ? ratio * 100 : ratio;
  return `${Math.max(0, Math.min(100, pct)).toFixed(1)}%`;
}

export function formatMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return "-";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

export function formatDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds)) return "-";
  const s = Math.max(0, Math.floor(seconds));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${s % 60}s`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ${m % 60}m`;
  const d = Math.floor(h / 24);
  return `${d}d ${h % 24}h`;
}

export function formatClock(iso: string | null | undefined): string {
  if (!iso) return "--:--:--";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso.slice(0, 8);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  return `${hh}:${mm}:${ss}`;
}

export function formatShortClock(iso: string | null | undefined): string {
  const full = formatClock(iso);
  return full.slice(0, 5);
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const y = d.getFullYear();
  const mo = String(d.getMonth() + 1).padStart(2, "0");
  const da = String(d.getDate()).padStart(2, "0");
  return `${y}-${mo}-${da} ${formatClock(iso)}`;
}

export function normalizeScore100(score: number): number {
  if (!Number.isFinite(score)) return 0;
  const raw = score <= 1.0001 ? score * 100 : score;
  return Math.max(0, Math.min(100, raw));
}

export function computeSavingsRatio(uploaded: number, rawEquiv: number): number {
  if (!Number.isFinite(rawEquiv) || rawEquiv <= 0) return 0;
  return Math.max(0, Math.min(1, 1 - uploaded / rawEquiv));
}

export function eventLabelKey(event: SseEventName | string): I18nKey | null {
  switch (event) {
    case "snapshot_committed":
      return "evtSnapshotCommitted";
    case "session_claimed":
      return "evtSessionClaimed";
    case "session_released":
      return "evtSessionReleased";
    case "session_expired":
      return "evtSessionExpired";
    case "peer_suspect":
      return "evtPeerSuspect";
    case "handoff_state":
      return "evtHandoffState";
    case "standby_ranked":
      return "evtStandbyRanked";
    case "audit_event":
      return "evtAuditEvent";
    case "resync_required":
      return "evtResyncRequired";
    case "console_line":
      return "evtConsoleLine";
    default:
      return null;
  }
}

export function standbyModeKey(mode: StandbyMode | string): I18nKey | null {
  if (mode === "hot_paper") return "modeHotPaper";
  if (mode === "warm") return "modeWarm";
  if (mode === "off") return "modeOff";
  return null;
}

export function policyLabelKey(policy: FilePolicyKind | string): I18nKey | null {
  if (policy === "mutable") return "policyMutable";
  if (policy === "readonly") return "policyReadonly";
  if (policy === "restricted") return "policyRestricted";
  if (policy === "ignored") return "policyIgnored";
  return null;
}

export function snapshotKindKey(kind: string): I18nKey | null {
  if (kind === "auto") return "kindAuto";
  if (kind === "manual") return "kindManual";
  if (kind === "handoff") return "kindHandoff";
  if (kind === "rollback") return "kindRollback";
  if (kind === "admin") return "kindAdmin";
  return null;
}

export function auditResultKey(result: string): I18nKey | null {
  if (result === "ok") return "resultOk";
  if (result === "denied") return "resultDenied";
  if (result === "error") return "resultError";
  return null;
}

/** Allow ONLY explicit `http:` or `https:` URLs to prevent `javascript:` / `data:` injection. */
export function safeExternalUrl(raw: string | null | undefined): string | null {
  if (!raw || typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.href;
    }
    return null;
  } catch {
    return null;
  }
}

export function summarizeSseEvent(evt: IncomingSseEvent, locale: Locale = "en"): string {
  const d = evt.data;
  const vi = locale === "vi";
  const str = (k: string): string =>
    typeof d[k] === "string" ? sanitizeLogLine(String(d[k])) : "";
  const num = (k: string): string => (typeof d[k] === "number" ? String(d[k]) : "");

  switch (evt.event) {
    case "snapshot_committed": {
      const host = str("host_id");
      const rev = num("rev") || "?";
      const size = formatBytes(typeof d.uploaded_bytes === "number" ? d.uploaded_bytes : null);
      if (vi) {
        return `rev ${rev}${host ? ` từ ${host}` : ""} (${size})`.trim();
      }
      return `rev ${rev}${host ? ` by ${host}` : ""} (${size})`.trim();
    }
    case "session_claimed": {
      const ep = num("host_epoch") || num("epoch") || "?";
      const host = str("host_id") || "host";
      return vi ? `${host} nhận khóa ở epoch ${ep}` : `${host} claimed epoch ${ep}`;
    }
    case "session_released": {
      const host = str("host_id") || "host";
      return vi ? `${host} đã gỡ khóa Host` : `${host} released lease lock`;
    }
    case "session_expired": {
      const ep = num("host_epoch") || num("epoch") || "?";
      const host = str("host_id") || "host";
      return vi ? `Khóa của ${host} hết hạn ở epoch ${ep}` : `${host} lease expired at epoch ${ep}`;
    }
    case "peer_suspect": {
      const host = str("host_id") || "host";
      return vi ? `${host} trễ tín hiệu Heartbeat` : `${host} missed heartbeat`;
    }
    case "handoff_state": {
      const state = str("state") || str("phase") || "IDLE";
      const from = str("from_host_id") || str("source_host_id");
      const to = str("to_host_id") || str("target_host_id");
      const msg = str("message") || str("error");
      const sep = vi ? "sang" : "to";
      const route = from && to ? `${from} ${sep} ${to}` : "";
      const detail = route && msg ? `${route} (${msg})` : route || msg;
      return `${state} ${detail}`.trim();
    }
    case "standby_ranked": {
      const count =
        typeof d.count === "number"
          ? d.count
          : Array.isArray(d.peers)
            ? d.peers.length
            : Array.isArray(d.standby)
              ? d.standby.length
              : 0;
      return vi
        ? `Cập nhật xếp hạng (${count} máy)`
        : `Standby ranking updated (${count} peers)`;
    }
    case "audit_event":
      return `${str("action")} ${str("target")} (${str("result") || "ok"})`.trim();
    case "resync_required":
      return vi
        ? "Tràn bộ đệm sự kiện, đã đồng bộ lại dữ liệu"
        : "Event stream buffer overflow; view refreshed";
    case "console_line":
      return str("line").slice(0, 120);
  }
}
