import type { TextFileFormat } from "../api/types";

export interface ValidationIssue {
  message: string;
  line: number | null;
}

/**
 * Lightweight client-side syntax check for immediate inline editor feedback.
 * Authoritative validation (including alias-disabled YAML and tomllib) still runs server-side.
 */
export function validateEditorText(
  path: string,
  format: TextFileFormat,
  content: string,
): ValidationIssue | null {
  const lower = path.toLowerCase();

  if (lower === "server.properties" || lower.endsWith("/server.properties")) {
    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const trimmed = (lines[i] ?? "").trim();
      if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("!")) continue;
      const m = /^rcon\.password\s*[:=]\s*(.+)$/.exec(trimmed);
      if (m && (m[1] ?? "").trim().length > 0) {
        return {
          message: "Leave rcon.password blank in synced server.properties. RCON secrets stay local on each Host.",
          line: i + 1,
        };
      }
    }
  }

  if (format === "json") {
    try {
      JSON.parse(content);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Invalid JSON syntax.";
      return { message: msg, line: extractJsonErrorLine(content, msg) };
    }
  }

  if (format === "yaml") {
    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i] ?? "";
      if (/^\t+/.test(line)) {
        return {
          message: "YAML indentation must use spaces rather than tabs.",
          line: i + 1,
        };
      }
      if (/(?:^|\s)[&*][A-Za-z0-9_-]+/.test(line.replace(/#.*$/, ""))) {
        return {
          message: "YAML anchors and aliases are blocked by server policy.",
          line: i + 1,
        };
      }
    }
  }

  return null;
}

function extractJsonErrorLine(content: string, msg: string): number | null {
  const lineMatch = /line\s+(\d+)/i.exec(msg);
  if (lineMatch && lineMatch[1]) {
    return Number.parseInt(lineMatch[1], 10);
  }
  const posMatch = /position\s+(\d+)/i.exec(msg);
  if (posMatch && posMatch[1]) {
    const pos = Number.parseInt(posMatch[1], 10);
    if (Number.isFinite(pos) && pos >= 0) {
      return content.slice(0, pos).split("\n").length;
    }
  }
  return null;
}

const JVM_MEM_RE = /^(\d+)([MmGg])$/;

export function parseJvmMemoryMb(value: string): number | null {
  const m = JVM_MEM_RE.exec(value.trim());
  if (!m || !m[1] || !m[2]) return null;
  const n = Number.parseInt(m[1], 10);
  if (!Number.isFinite(n) || n <= 0) return null;
  return m[2].toUpperCase() === "G" ? n * 1024 : n;
}

export function isValidConsoleCommand(cmd: string): string | null {
  const trimmed = cmd.trim();
  if (!trimmed) return "Enter a command before sending.";
  if (trimmed.length > 512) return "Commands are capped at 512 characters.";
  if (/[\x00-\x1f\x7f]/.test(trimmed)) {
    return "Commands must be a single line without control characters.";
  }
  return null;
}

const IPV4_RE =
  /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\/(?:3[0-2]|[12]?\d))?$/;

export function isPlausibleIpOrCidr(value: string): boolean {
  const s = value.trim();
  if (!s || s.includes("%") || /\s/.test(s)) return false;
  if (IPV4_RE.test(s)) return true;
  // IPv6 or IPv6/prefix quick sanity check (server enforces ipaddress.ip_network)
  if (s.includes(":")) {
    const [addr, prefix, extra] = s.split("/");
    if (extra !== undefined || !addr) return false;
    if (!/^[0-9a-fA-F:]+$/.test(addr)) return false;
    if (prefix !== undefined) {
      const p = Number.parseInt(prefix, 10);
      if (!/^\d{1,3}$/.test(prefix) || p < 0 || p > 128) return false;
    }
    return true;
  }
  return false;
}
