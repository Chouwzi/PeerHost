import { useState } from "preact/hooks";
import { ApiError, api } from "../api/client";
import type { AuthSession } from "../api/types";
import {
  IconAlert,
  IconBrand,
  IconEye,
  IconEyeOff,
  IconGlobe,
  IconMonitor,
  IconMoon,
  IconRefresh,
  IconSun,
} from "../components/Icons";
import { useI18n } from "../lib/i18n";
import type { ThemeMode } from "../lib/theme";

export function LoginView({
  disabled,
  notice,
  theme,
  onCycleTheme,
  onToggleLocale,
  onSignedIn,
  onRetryStatus,
}: {
  disabled: boolean;
  notice: string | null;
  theme: ThemeMode;
  onCycleTheme: () => void;
  onToggleLocale: () => void;
  onSignedIn: (session: AuthSession) => void;
  onRetryStatus: () => void;
}) {
  const { t, locale } = useI18n();
  const [adminKey, setAdminKey] = useState("");
  const [reveal, setReveal] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: Event) => {
    e.preventDefault();
    const cleaned = adminKey.trim();
    if (!cleaned) {
      setError(t("adminKeyRequired"));
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      const session = await api.login(cleaned);
      setAdminKey("");
      onSignedIn(session);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError("Sign in failed. Retry after checking server availability.");
      }
    } finally {
      setSubmitting(false);
    }
  };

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
    <main class="auth-screen">
      <div class="auth-sheet">
        <div class="stack-sm">
          <div class="brand-mark">
            <span class="brand-glyph">
              <IconBrand size={13} />
            </span>
            <span>{t("brand")}</span>
          </div>
          <h1 class="page-title">
            {disabled ? t("disabledTitle") : t("signInTitle")}
          </h1>
          <p class="page-subtitle">
            {disabled ? t("disabledDesc") : t("signInSubtitle")}
          </p>
        </div>

        {notice && !disabled ? (
          <div class="banner banner-warn" role="status">
            <span class="banner-copy">
              <IconAlert size={15} />
              <span>{notice}</span>
            </span>
          </div>
        ) : null}

        {disabled ? (
          <div class="stack-md">
            <pre class="code-block">PEERHOST_ADMIN_KEY=replace-with-32-byte-random-token</pre>
            <button
              type="button"
              class="btn btn-secondary btn-lg btn-full"
              onClick={onRetryStatus}
            >
              <IconRefresh size={15} />
              <span>{t("retry")}</span>
            </button>
          </div>
        ) : (
          <form class="stack-md" onSubmit={handleSubmit} novalidate>
            <div class="field">
              <label class="field-label" for="admin-key-input">
                {t("adminKeyLabel")}
              </label>
              <div class="input-wrap">
                <input
                  id="admin-key-input"
                  type={reveal ? "text" : "password"}
                  class="input mono"
                  autocomplete="current-password"
                  value={adminKey}
                  placeholder={t("adminKeyPlaceholder")}
                  disabled={submitting}
                  autoFocus
                  onInput={(e) => {
                    setAdminKey((e.target as HTMLInputElement).value);
                    if (error) setError(null);
                  }}
                />
                <button
                  type="button"
                  class="input-suffix"
                  aria-label={reveal ? t("hideKey") : t("showKey")}
                  onClick={() => setReveal((v) => !v)}
                >
                  {reveal ? <IconEyeOff size={15} /> : <IconEye size={15} />}
                </button>
              </div>
              {error ? (
                <p class="field-error" role="alert">
                  {error}
                </p>
              ) : null}
            </div>

            <button
              type="submit"
              class="btn btn-primary btn-lg btn-full"
              disabled={submitting}
            >
              {submitting ? t("signingIn") : t("signInBtn")}
            </button>
          </form>
        )}
      </div>

      <div class="auth-footer-bar">
        <button type="button" class="pref-btn" onClick={onToggleLocale}>
          <IconGlobe size={13} />
          <span>{locale === "en" ? "EN" : "VI"}</span>
        </button>
        <button type="button" class="pref-btn" onClick={onCycleTheme}>
          {themeIcon}
          <span>{themeLabel}</span>
        </button>
      </div>
    </main>
  );
}
