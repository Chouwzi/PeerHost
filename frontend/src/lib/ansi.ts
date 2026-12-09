export interface AnsiSegment {
  text: string;
  cls: string;
}

const SGR_REGEX = /\x1b\[([0-9;]*)m/g;
// Strip 7-bit & 8-bit OSC, DCS/SOS/PM/APC sequences before SGR parsing so nested SGR bytes cannot leak.
const STRIP_STRING_SEQ =
  /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\|$)|\x9d[^\x07\x9c\x1b]*(?:\x07|\x9c|\x1b\\|$)|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[\s\S]*?(?:\x1b\\|\x9c|$)/g;
const STRIP_OTHER_CTRL =
  /\x1b\[[0-9;?]*[ -/]*[@-~]|\x9b[0-9;?]*[ -/]*[@-~]|\x1b[ -/]+[@-~]|\x1b[@-Z\\-_c]|[\x00-\x08\x0b-\x1f\x7f-\x9f]/g;
const STRIP_LINE_BREAKS = /[\r\n]+/g;

/**
 * Parses safe ANSI SGR color codes into CSS-classed text segments.
 * Strips OSC, DCS/SOS/PM/APC, non-SGR CSI, C0, and C1 control sequences first.
 * Never returns HTML; callers render segments strictly as escaped text nodes.
 */
export function parseAnsiLine(raw: string): AnsiSegment[] {
  const preCleaned = raw.replace(STRIP_STRING_SEQ, "");
  const segments: AnsiSegment[] = [];
  let bold = false;
  let dim = false;
  let color = "";

  const buildClass = (): string => {
    const parts: string[] = [];
    if (bold) parts.push("ansi-bold");
    if (dim) parts.push("ansi-dim");
    if (color) parts.push(color);
    return parts.join(" ");
  };

  let lastIndex = 0;
  let match: RegExpExecArray | null;
  SGR_REGEX.lastIndex = 0;

  while ((match = SGR_REGEX.exec(preCleaned)) !== null) {
    if (match.index > lastIndex) {
      const chunk = preCleaned
        .slice(lastIndex, match.index)
        .replace(STRIP_OTHER_CTRL, "");
      if (chunk) segments.push({ text: chunk, cls: buildClass() });
    }
    const codes = (match[1] ?? "0")
      .split(";")
      .map((s) => Number.parseInt(s || "0", 10));
    for (const c of codes) {
      if (c === 0) {
        bold = false;
        dim = false;
        color = "";
      } else if (c === 1) {
        bold = true;
      } else if (c === 2) {
        dim = true;
      } else if (c === 22) {
        bold = false;
        dim = false;
      } else if (c === 31 || c === 91) {
        color = "ansi-red";
      } else if (c === 32 || c === 92) {
        color = "ansi-green";
      } else if (c === 33 || c === 93) {
        color = "ansi-yellow";
      } else if (c === 34 || c === 94) {
        color = "ansi-blue";
      } else if (c === 36 || c === 96) {
        color = "ansi-cyan";
      } else if (c === 39) {
        color = "";
      }
    }
    lastIndex = SGR_REGEX.lastIndex;
  }

  if (lastIndex < preCleaned.length) {
    const tail = preCleaned.slice(lastIndex).replace(STRIP_OTHER_CTRL, "");
    if (tail) segments.push({ text: tail, cls: buildClass() });
  }

  if (segments.length === 0) {
    segments.push({ text: "", cls: "" });
  }
  return segments;
}

export function stripAnsi(raw: string): string {
  return raw
    .replace(STRIP_STRING_SEQ, "")
    .replace(SGR_REGEX, "")
    .replace(STRIP_OTHER_CTRL, "");
}

/** Strips all terminal escapes, C0/C1 controls, and line breaks for safe single-line .log export. */
export function sanitizeLogLine(raw: string): string {
  return stripAnsi(raw).replace(STRIP_LINE_BREAKS, " ");
}
