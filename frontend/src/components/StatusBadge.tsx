import type { ComponentChildren } from "preact";

export type BadgeTone = "neutral" | "accent" | "ok" | "warn" | "danger" | "info";

export function StatusBadge({
  tone = "neutral",
  dot = false,
  children,
}: {
  tone?: BadgeTone;
  dot?: boolean;
  children: ComponentChildren;
}) {
  const dotCls =
    tone === "ok"
      ? "dot-ok"
      : tone === "warn"
        ? "dot-warn"
        : tone === "danger"
          ? "dot-danger"
          : tone === "info" || tone === "accent"
            ? "dot-info"
            : "dot-muted";

  return (
    <span class={`badge badge-${tone}`}>
      {dot ? <span class={`dot ${dotCls}`} aria-hidden="true" /> : null}
      {children}
    </span>
  );
}
