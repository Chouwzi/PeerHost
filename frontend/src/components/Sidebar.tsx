import type { ComponentChildren } from "preact";
import type { SseConnectionState } from "../api/sse";
import { useI18n, type I18nKey } from "../lib/i18n";
import { ROUTE_PATHS, type RouteId } from "../lib/router";
import type { ThemeMode } from "../lib/theme";
import {
  IconBrand,
  IconClose,
  IconFailover,
  IconFolder,
  IconGlobe,
  IconLogOut,
  IconMenu,
  IconMonitor,
  IconMoon,
  IconOverview,
  IconPackage,
  IconSearch,
  IconSettings,
  IconSnapshots,
  IconSun,
  IconTerminal,
  IconUsers,
} from "./Icons";

export interface NavBadges {
  onlinePlayers: number;
  handoffAlert: "active" | "abort" | null;
  orphanWarn: boolean;
  consoleErrors: number;
}

const NAV_GROUPS: ReadonlyArray<{
  groupKey: I18nKey;
  items: ReadonlyArray<{
    id: RouteId;
    labelKey: I18nKey;
    icon: ComponentChildren;
  }>;
}> = [
  {
    groupKey: "navGroupOps",
    items: [
      { id: "overview", labelKey: "navOverview", icon: <IconOverview size={16} /> },
      { id: "failover", labelKey: "navFailover", icon: <IconFailover size={16} /> },
      { id: "players", labelKey: "navPlayers", icon: <IconUsers size={16} /> },
    ],
  },
  {
    groupKey: "navGroupWorld",
    items: [
      { id: "snapshots", labelKey: "navSnapshots", icon: <IconSnapshots size={16} /> },
      { id: "files", labelKey: "navFiles", icon: <IconFolder size={16} /> },
      { id: "addons", labelKey: "navAddons", icon: <IconPackage size={16} /> },
    ],
  },
  {
    groupKey: "navGroupSystem",
    items: [
      { id: "console", labelKey: "navConsole", icon: <IconTerminal size={16} /> },
      { id: "settings", labelKey: "navSettings", icon: <IconSettings size={16} /> },
    ],
  },
];

export function Sidebar({
  route,
  mobileOpen,
  onCloseMobile,
  onOpenMobile,
  onNavigate,
  onOpenPalette,
  sseState,
  activeHostId,
  badges,
  theme,
  onCycleTheme,
  onToggleLocale,
  onSignOut,
}: {
  route: RouteId;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  onOpenMobile: () => void;
  onNavigate: (r: RouteId) => void;
  onOpenPalette: () => void;
  sseState: SseConnectionState;
  activeHostId: string | null;
  badges: NavBadges;
  theme: ThemeMode;
  onCycleTheme: () => void;
  onToggleLocale: () => void;
  onSignOut: () => void;
}) {
  const { t, locale } = useI18n();

  const streamDot =
    sseState === "open"
      ? "dot-ok"
      : sseState === "connecting" || sseState === "reconnecting"
        ? "dot-warn"
        : "dot-muted";

  const streamLabel =
    sseState === "open"
      ? t("streamLive")
      : sseState === "connecting"
        ? t("streamConnecting")
        : sseState === "reconnecting"
          ? t("streamReconnecting")
          : t("streamOffline");

  const themeIcon =
    theme === "light" ? (
      <IconSun size={13} />
    ) : theme === "dark" ? (
      <IconMoon size={13} />
    ) : (
      <IconMonitor size={13} />
    );

  const themeLabel =
    theme === "light"
      ? t("themeLight")
      : theme === "dark"
        ? t("themeDark")
        : t("themeSystem");

  const renderBadge = (id: RouteId): ComponentChildren => {
    if (id === "players" && badges.onlinePlayers > 0) {
      return <span class="nav-badge nav-badge-ok">{badges.onlinePlayers}</span>;
    }
    if (id === "failover" && badges.handoffAlert) {
      return (
        <span
          class={
            badges.handoffAlert === "abort"
              ? "dot dot-danger"
              : "dot dot-info"
          }
          aria-hidden="true"
        />
      );
    }
    if (id === "snapshots" && badges.orphanWarn) {
      return <span class="dot dot-warn" aria-hidden="true" />;
    }
    if (id === "console" && badges.consoleErrors > 0) {
      return (
        <span class="nav-badge nav-badge-danger">
          {badges.consoleErrors > 99 ? "99+" : badges.consoleErrors}
        </span>
      );
    }
    return null;
  };

  return (
    <>
      <header class="mobile-topbar">
        <div class="mobile-topbar-left">
          <button
            type="button"
            class="btn btn-ghost btn-icon-sm"
            aria-label={t("openMenu")}
            aria-expanded={mobileOpen}
            onClick={onOpenMobile}
          >
            <IconMenu size={18} />
          </button>
          <span class="brand-mark">
            <span class="brand-glyph">
              <IconBrand size={13} />
            </span>
            <span>{t("brand")}</span>
          </span>
        </div>
        <div class="toolbar-group">
          <span class={`dot ${streamDot}`} title={streamLabel} />
          <button
            type="button"
            class="btn btn-secondary btn-icon-sm"
            aria-label={t("quickJump")}
            onClick={onOpenPalette}
          >
            <IconSearch size={15} />
          </button>
        </div>
      </header>

      {mobileOpen ? (
        <div
          class="sidebar-scrim"
          aria-hidden="true"
          onClick={onCloseMobile}
        />
      ) : null}

      <aside
        class={mobileOpen ? "sidebar sidebar-open" : "sidebar"}
        aria-label={t("brand")}
      >
        <div class="sidebar-brand">
          <a
            href={ROUTE_PATHS.overview}
            class="brand-mark"
            onClick={(e) => {
              e.preventDefault();
              onNavigate("overview");
              onCloseMobile();
            }}
          >
            <span class="brand-glyph">
              <IconBrand size={13} />
            </span>
            <span>{t("brand")}</span>
          </a>
          <button
            type="button"
            class="btn btn-ghost btn-icon-sm sidebar-close"
            aria-label={t("closeMenu")}
            onClick={onCloseMobile}
          >
            <IconClose size={16} />
          </button>
        </div>

        {/* Top operational status summary (keeps critical host & stream status visible at top) */}
        <div class="sidebar-status">
          <span class="sidebar-status-host truncate" title={activeHostId || t("unlockedHost")}>
            <span
              class={`dot ${activeHostId ? "dot-ok" : "dot-muted"}`}
              aria-hidden="true"
            />
            <span class={activeHostId ? "mono truncate" : "truncate text-muted"}>
              {activeHostId || t("unlockedHost")}
            </span>
          </span>
          <span class="sidebar-status-stream" title={streamLabel}>
            <span class={`dot ${streamDot}`} aria-hidden="true" />
            <span>{streamLabel}</span>
          </span>
        </div>

        <button
          type="button"
          class="jump-trigger"
          onClick={() => {
            onCloseMobile();
            onOpenPalette();
          }}
        >
          <span class="jump-trigger-left truncate">
            <IconSearch size={13} />
            <span class="truncate">{t("quickJump")}</span>
          </span>
          <span class="kbd">Ctrl K</span>
        </button>

        <nav class="nav-list" aria-label={t("navPrimaryLabel")}>
          {NAV_GROUPS.map((group) => (
            <div key={group.groupKey} class="nav-group">
              <div class="nav-group-label">{t(group.groupKey)}</div>
              {group.items.map((item) => {
                const active = item.id === route;
                return (
                  <a
                    key={item.id}
                    href={ROUTE_PATHS[item.id]}
                    class={active ? "nav-item nav-item-active" : "nav-item"}
                    aria-current={active ? "page" : undefined}
                    onClick={(e) => {
                      e.preventDefault();
                      onNavigate(item.id);
                      onCloseMobile();
                    }}
                  >
                    <span class="nav-item-main truncate">
                      {item.icon}
                      <span class="truncate">{t(item.labelKey)}</span>
                    </span>
                    {renderBadge(item.id)}
                  </a>
                );
              })}
            </div>
          ))}
        </nav>

        <div class="sidebar-footer">
          <div class="sidebar-prefs">
            <button
              type="button"
              class="pref-btn"
              onClick={onToggleLocale}
              title={t("langToggleLabel")}
              aria-label={t("langToggleLabel")}
            >
              <IconGlobe size={13} />
              <span>{locale === "en" ? "EN" : "VI"}</span>
            </button>
            <button
              type="button"
              class="pref-btn"
              onClick={onCycleTheme}
              title={themeLabel}
              aria-label={`${t("paletteTheme")}: ${themeLabel}`}
            >
              {themeIcon}
              <span>{themeLabel}</span>
            </button>
          </div>

          <button type="button" class="signout-btn" onClick={onSignOut}>
            <IconLogOut size={14} />
            <span>{t("signOut")}</span>
          </button>
        </div>
      </aside>
    </>
  );
}
