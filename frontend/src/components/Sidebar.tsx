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

const NAV_ITEMS: ReadonlyArray<{
  id: RouteId;
  labelKey: I18nKey;
  icon: ComponentChildren;
}> = [
  { id: "overview", labelKey: "navOverview", icon: <IconOverview size={16} /> },
  { id: "failover", labelKey: "navFailover", icon: <IconFailover size={16} /> },
  { id: "snapshots", labelKey: "navSnapshots", icon: <IconSnapshots size={16} /> },
  { id: "files", labelKey: "navFiles", icon: <IconFolder size={16} /> },
  { id: "addons", labelKey: "navAddons", icon: <IconPackage size={16} /> },
  { id: "players", labelKey: "navPlayers", icon: <IconUsers size={16} /> },
  { id: "settings", labelKey: "navSettings", icon: <IconSettings size={16} /> },
  { id: "console", labelKey: "navConsole", icon: <IconTerminal size={16} /> },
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
            <IconSearch size={14} />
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

        <nav class="nav-list" aria-label="Primary">
          {NAV_ITEMS.map((item) => {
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
                {item.icon}
                <span class="truncate">{t(item.labelKey)}</span>
              </a>
            );
          })}
        </nav>

        <div class="sidebar-footer">
          <div class="stream-indicator">
            <span class="stream-indicator-left truncate">
              <span class={`dot ${streamDot}`} aria-hidden="true" />
              <span class="truncate">{streamLabel}</span>
            </span>
            {activeHostId ? (
              <span class="mono truncate" title={activeHostId}>
                {activeHostId}
              </span>
            ) : null}
          </div>

          <div class="sidebar-prefs">
            <button
              type="button"
              class="pref-btn"
              onClick={onToggleLocale}
              title="Language"
            >
              <IconGlobe size={13} />
              <span>{locale === "en" ? "EN" : "VI"}</span>
            </button>
            <button
              type="button"
              class="pref-btn"
              onClick={onCycleTheme}
              title={themeLabel}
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
