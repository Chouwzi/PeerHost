import type { ComponentChildren } from "preact";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { useI18n } from "../lib/i18n";
import type { RouteId } from "../lib/router";
import type { ConsoleTab } from "../views/ConsoleView";
import {
  IconActivity,
  IconFailover,
  IconFolder,
  IconGlobe,
  IconOverview,
  IconPackage,
  IconRefresh,
  IconSearch,
  IconSettings,
  IconSnapshots,
  IconSun,
  IconTerminal,
  IconUsers,
} from "./Icons";

interface PaletteCommand {
  id: string;
  label: string;
  hint: string;
  keywords: string;
  icon: ComponentChildren;
  run: () => void;
}

export function CommandPalette({
  open,
  onClose,
  onNavigate,
  onOpenConsoleTab,
  onCycleTheme,
  onToggleLocale,
  onRefresh,
}: {
  open: boolean;
  onClose: () => void;
  onNavigate: (r: RouteId) => void;
  onOpenConsoleTab: (tab: ConsoleTab) => void;
  onCycleTheme: () => void;
  onToggleLocale: () => void;
  onRefresh: () => void;
}) {
  const { t, locale } = useI18n();
  const [query, setQuery] = useState("");
  const [activeIdx, setActiveIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const commands = useMemo<PaletteCommand[]>(
    () => [
      {
        id: "overview",
        label: t("navOverview"),
        hint: "/admin",
        keywords: "home status cpu ram disk chart kpi lease lock overview tong quan bieu do",
        icon: <IconOverview size={15} />,
        run: () => onNavigate("overview"),
      },
      {
        id: "failover",
        label: t("navFailover"),
        hint: "/admin/failover",
        keywords: "handoff transfer lock gate limbo tunnel proxy standby chuyen quyen",
        icon: <IconFailover size={15} />,
        run: () => onNavigate("failover"),
      },
      {
        id: "players",
        label: t("navPlayers"),
        hint: "/admin/players",
        keywords: "whitelist ops banned ip cidr kick limbo nguoi choi",
        icon: <IconUsers size={15} />,
        run: () => onNavigate("players"),
      },
      {
        id: "snapshots",
        label: t("navSnapshots"),
        hint: "/admin/snapshots",
        keywords: "rev backup rollback restore diff gc archive blake3 ban chup",
        icon: <IconSnapshots size={15} />,
        run: () => onNavigate("snapshots"),
      },
      {
        id: "files",
        label: t("navFiles"),
        hint: "/admin/files",
        keywords: "upload edit properties yaml json folder world tep tin",
        icon: <IconFolder size={15} />,
        run: () => onNavigate("files"),
      },
      {
        id: "addons",
        label: t("navAddons"),
        hint: "/admin/addons",
        keywords: "mods plugins jar paper fabric forge quilt neoforge",
        icon: <IconPackage size={15} />,
        run: () => onNavigate("addons"),
      },
      {
        id: "console",
        label: t("navConsole"),
        hint: "/admin/console",
        keywords: "logs sse command stream terminal console",
        icon: <IconTerminal size={15} />,
        run: () => onOpenConsoleTab("console"),
      },
      {
        id: "events",
        label: t("jumpEvents"),
        hint: "/admin/console",
        keywords: "events sync failover su kien dong bo",
        icon: <IconActivity size={15} />,
        run: () => onOpenConsoleTab("events"),
      },
      {
        id: "audit",
        label: t("jumpAudit"),
        hint: "/admin/console",
        keywords: "audit log history security nhat ky quan tri",
        icon: <IconTerminal size={15} />,
        run: () => onOpenConsoleTab("audit"),
      },
      {
        id: "settings",
        label: t("navSettings"),
        hint: "/admin/settings",
        keywords: "config jvm memory env quota heartbeat port cai dat",
        icon: <IconSettings size={15} />,
        run: () => onNavigate("settings"),
      },
      {
        id: "refresh",
        label: t("refresh"),
        hint: t("paletteAction"),
        keywords: "reload sync fetch lam moi",
        icon: <IconRefresh size={15} />,
        run: onRefresh,
      },
      {
        id: "theme",
        label: `${t("themeLight")} / ${t("themeDark")} / ${t("themeSystem")}`,
        hint: t("paletteTheme"),
        keywords: "appearance color dark light mode giao dien",
        icon: <IconSun size={15} />,
        run: onCycleTheme,
      },
      {
        id: "lang",
        label: locale === "en" ? "Switch language to Vietnamese" : "Chuyển ngôn ngữ sang tiếng Anh",
        hint: t("paletteLanguage"),
        keywords: "language english vietnamese ngon ngu en vi",
        icon: <IconGlobe size={15} />,
        run: onToggleLocale,
      },
    ],
    [t, locale, onNavigate, onOpenConsoleTab, onCycleTheme, onToggleLocale, onRefresh],
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return commands;
    return commands.filter(
      (c) =>
        c.label.toLowerCase().includes(q) ||
        c.hint.toLowerCase().includes(q) ||
        c.keywords.toLowerCase().includes(q),
    );
  }, [commands, query]);

  useEffect(() => {
    if (!open) return;
    setQuery("");
    setActiveIdx(0);
    window.setTimeout(() => inputRef.current?.focus(), 0);
  }, [open]);

  useEffect(() => {
    setActiveIdx(0);
  }, [query]);

  if (!open) return null;

  const onKeyDown = (e: KeyboardEvent) => {
    if (e.key === "Escape") {
      e.preventDefault();
      onClose();
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      setActiveIdx((i) => (filtered.length === 0 ? 0 : (i + 1) % filtered.length));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActiveIdx((i) =>
        filtered.length === 0 ? 0 : (i - 1 + filtered.length) % filtered.length,
      );
    } else if (e.key === "Enter") {
      e.preventDefault();
      const target = filtered[activeIdx];
      if (target) {
        target.run();
        onClose();
      }
    }
  };

  return (
    <div
      class="palette-scrim"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        class="palette"
        role="dialog"
        aria-modal="true"
        aria-label={t("quickJump")}
        onKeyDown={onKeyDown}
      >
        <div class="palette-input-row">
          <IconSearch size={16} />
          <input
            ref={inputRef}
            type="text"
            class="palette-input"
            value={query}
            placeholder={t("quickJumpPlaceholder")}
            onInput={(e) => setQuery((e.target as HTMLInputElement).value)}
          />
          <span class="kbd">Esc</span>
        </div>
        <div class="palette-list" role="listbox">
          {filtered.length === 0 ? (
            <div class="panel-body-tight text-muted">{t("noResults")}</div>
          ) : (
            filtered.map((item, idx) => (
              <button
                key={item.id}
                type="button"
                role="option"
                aria-selected={idx === activeIdx}
                class={
                  idx === activeIdx
                    ? "palette-item palette-item-active"
                    : "palette-item"
                }
                onMouseEnter={() => setActiveIdx(idx)}
                onClick={() => {
                  item.run();
                  onClose();
                }}
              >
                <span class="palette-item-left">
                  {item.icon}
                  <span>{item.label}</span>
                </span>
                <span class="palette-hint mono">{item.hint}</span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
