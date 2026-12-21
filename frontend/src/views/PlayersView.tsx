import { useCallback, useEffect, useMemo, useState } from "preact/hooks";
import { ApiError, api } from "../api/client";
import type {
  BannedIpEntry,
  BannedPlayerEntry,
  LivePlayer,
  LivePlayersResponse,
  OpEntry,
  PlayerListEntry,
  PlayerListName,
  WhitelistEntry,
} from "../api/types";
import { IconAlert, IconPlus, IconRefresh, IconTrash } from "../components/Icons";
import { Modal } from "../components/Modal";
import { StatusBadge } from "../components/StatusBadge";
import { useToast } from "../components/Toast";
import { formatDateTime, formatMs } from "../lib/format";
import { useI18n, type I18nKey } from "../lib/i18n";
import { isPlausibleIpOrCidr } from "../lib/validators";

const LIST_TABS: ReadonlyArray<{ id: PlayerListName; labelKey: I18nKey }> = [
  { id: "whitelist", labelKey: "tabWhitelist" },
  { id: "ops", labelKey: "tabOps" },
  { id: "banned-players", labelKey: "tabBannedPlayers" },
  { id: "banned-ips", labelKey: "tabBannedIps" },
];

export function PlayersView({ refreshTick }: { refreshTick: number }) {
  const { t } = useI18n();
  const toast = useToast();

  const [live, setLive] = useState<LivePlayersResponse | null>(null);
  const [liveLoading, setLiveLoading] = useState(true);
  const [liveError, setLiveError] = useState<string | null>(null);
  const [kickTarget, setKickTarget] = useState<LivePlayer | null>(null);
  const [kickReason, setKickReason] = useState("");
  const [liveBusy, setLiveBusy] = useState(false);

  const [activeList, setActiveList] = useState<PlayerListName>("whitelist");
  const [entries, setEntries] = useState<PlayerListEntry[]>([]);
  const [listFilter, setListFilter] = useState("");
  const [listLoading, setListLoading] = useState(true);
  const [listError, setListError] = useState<string | null>(null);

  const [nameInput, setNameInput] = useState("");
  const [uuidInput, setUuidInput] = useState("");
  const [opLevel, setOpLevel] = useState(4);
  const [bypassLimit, setBypassLimit] = useState(false);
  const [ipInput, setIpInput] = useState("");
  const [reasonInput, setReasonInput] = useState("");
  const [expiresInput, setExpiresInput] = useState("forever");
  const [formError, setFormError] = useState<string | null>(null);
  const [addBusy, setAddBusy] = useState(false);

  const loadLive = useCallback(async (signal?: AbortSignal) => {
    setLiveLoading(true);
    try {
      const res = await api.getLivePlayers(signal);
      setLive(res);
      setLiveError(null);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      setLiveError(err instanceof ApiError ? err.message : "Failed to load live players.");
    } finally {
      setLiveLoading(false);
    }
  }, []);

  const loadList = useCallback(async (listName: PlayerListName, signal?: AbortSignal) => {
    setListLoading(true);
    try {
      const res = await api.getPlayerList(listName, signal);
      setEntries(res.entries);
      setListError(null);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      setListError(err instanceof ApiError ? err.message : "Failed to load player list.");
    } finally {
      setListLoading(false);
    }
  }, []);

  useEffect(() => {
    const ac = new AbortController();
    void loadLive(ac.signal);
    return () => ac.abort();
  }, [loadLive, refreshTick]);

  useEffect(() => {
    const ac = new AbortController();
    setFormError(null);
    setListFilter("");
    void loadList(activeList, ac.signal);
    return () => ac.abort();
  }, [activeList, loadList, refreshTick]);

  const filteredEntries = useMemo(() => {
    const q = listFilter.trim().toLowerCase();
    if (!q) return entries;
    return entries.filter((row) => {
      if ("ip" in row) {
        return (
          row.ip.toLowerCase().includes(q) ||
          (row.reason ?? "").toLowerCase().includes(q) ||
          (row.source ?? "").toLowerCase().includes(q)
        );
      }
      const reason = "reason" in row ? (row.reason ?? "") : "";
      return (
        row.name.toLowerCase().includes(q) ||
        row.uuid.toLowerCase().includes(q) ||
        reason.toLowerCase().includes(q)
      );
    });
  }, [entries, listFilter]);

  const handleLimbo = async (player: LivePlayer) => {
    setLiveBusy(true);
    try {
      await api.movePlayerToLimbo(player.id);
      toast.push("ok", `${player.name}: ${t("movedToLimbo")}`);
      void loadLive();
    } catch (err) {
      toast.push("danger", err instanceof ApiError ? err.message : "Failed to move player.");
    } finally {
      setLiveBusy(false);
    }
  };

  const handleKick = async () => {
    if (!kickTarget) return;
    setLiveBusy(true);
    try {
      await api.kickPlayer(kickTarget.id, kickReason.trim() || undefined);
      toast.push("ok", `${kickTarget.name}: ${t("kickedPlayer")}`);
      setKickTarget(null);
      setKickReason("");
      void loadLive();
    } catch (err) {
      toast.push("danger", err instanceof ApiError ? err.message : "Kick failed.");
    } finally {
      setLiveBusy(false);
    }
  };

  const handleAdd = async (e: Event) => {
    e.preventDefault();
    setFormError(null);

    let payload:
      | { name: string; uuid?: string }
      | { name: string; uuid?: string; level: number; bypassesPlayerLimit: boolean }
      | { name: string; uuid?: string; reason?: string; expires?: string }
      | { ip: string; reason?: string; expires?: string };

    if (activeList === "banned-ips") {
      const ip = ipInput.trim();
      if (!isPlausibleIpOrCidr(ip)) {
        setFormError(t("invalidIpCidr"));
        return;
      }
      payload = {
        ip,
        reason: reasonInput.trim() || undefined,
        expires: expiresInput.trim() || "forever",
      };
    } else {
      const name = nameInput.trim();
      if (!name) {
        setFormError(t("playerNameRequired"));
        return;
      }
      const uuid = uuidInput.trim() || undefined;
      if (activeList === "whitelist") {
        payload = { name, uuid };
      } else if (activeList === "ops") {
        payload = { name, uuid, level: opLevel, bypassesPlayerLimit: bypassLimit };
      } else {
        payload = {
          name,
          uuid,
          reason: reasonInput.trim() || undefined,
          expires: expiresInput.trim() || "forever",
        };
      }
    }

    setAddBusy(true);
    try {
      const res = await api.addPlayerListEntry(activeList, payload);
      setEntries(res.entries);
      setNameInput("");
      setUuidInput("");
      setIpInput("");
      setReasonInput("");
      setExpiresInput("forever");
      toast.push("ok", t("entryAdded"));
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : "Failed to add entry.";
      setFormError(msg);
      toast.push("danger", msg);
    } finally {
      setAddBusy(false);
    }
  };

  const handleRemove = async (target: string) => {
    try {
      const res = await api.deletePlayerListEntry(activeList, target);
      setEntries(res.entries);
      toast.push("ok", t("entryRemoved"));
    } catch (err) {
      toast.push("danger", err instanceof ApiError ? err.message : "Failed to remove entry.");
    }
  };

  const formatExpires = (raw: string | null | undefined): string => {
    if (!raw || raw.toLowerCase() === "forever") return t("expiresForever");
    return raw;
  };

  return (
    <div class="view-stage">
      <header class="page-header">
        <div class="page-header-copy">
          <h1 class="page-title">{t("playersTitle")}</h1>
          <p class="page-subtitle">{t("playersSub")}</p>
        </div>
        <div class="page-actions">
          <button
            type="button"
            class="btn btn-secondary"
            disabled={liveLoading || listLoading}
            onClick={() => {
              void loadLive();
              void loadList(activeList);
            }}
          >
            <IconRefresh size={14} />
            <span>{t("refresh")}</span>
          </button>
        </div>
      </header>

      {/* Live Game Proxy players */}
      <section class="panel">
        <div class="panel-head">
          <div class="row-wrap">
            <h2 class="panel-title">{t("livePlayersTitle")}</h2>
            {live ? (
              <StatusBadge
                tone={!live.proxy_enabled ? "neutral" : live.proxy_healthy ? "ok" : "warn"}
                dot
              >
                {!live.proxy_enabled ? t("proxyDisabled") : String(live.players.length)}
              </StatusBadge>
            ) : null}
          </div>
        </div>

        {liveError ? (
          <div class="panel-body">
            <div class="banner banner-danger" role="alert">
              <span class="banner-copy">
                <IconAlert size={15} />
                <span>{liveError}</span>
              </span>
            </div>
          </div>
        ) : !live?.proxy_enabled ? (
          <div class="empty-state">
            <div class="empty-title">
              {liveLoading ? t("loading") : t("proxyOffTitle")}
            </div>
            {!liveLoading ? (
              <p class="empty-desc">{live?.message || t("proxyOffDesc")}</p>
            ) : null}
          </div>
        ) : live.players.length === 0 ? (
          <div class="empty-state">
            <div class="empty-title">{t("noLivePlayersTitle")}</div>
            <p class="empty-desc">{t("noLivePlayersDesc")}</p>
          </div>
        ) : (
          <div class="table-wrap">
            <table class="table">
              <thead>
                <tr>
                  <th>{t("colPlayer")}</th>
                  <th>{t("colUuid")}</th>
                  <th>{t("colServer")}</th>
                  <th class="col-num">{t("colPing")}</th>
                  <th class="col-num">{t("colAction")}</th>
                </tr>
              </thead>
              <tbody>
                {live.players.map((p) => (
                  <tr key={p.id}>
                    <td>{p.name}</td>
                    <td class="mono text-muted">{p.uuid}</td>
                    <td>
                      <StatusBadge tone={p.in_limbo ? "warn" : "ok"} dot>
                        {p.in_limbo ? t("inLimbo") : p.server || t("onHost")}
                      </StatusBadge>
                    </td>
                    <td class="col-num tnum">{formatMs(p.ping_ms)}</td>
                    <td class="col-num">
                      <div class="row-actions">
                        <button
                          type="button"
                          class="btn btn-secondary btn-sm"
                          disabled={liveBusy || p.in_limbo}
                          onClick={() => void handleLimbo(p)}
                        >
                          {t("moveToLimbo")}
                        </button>
                        <button
                          type="button"
                          class="btn btn-danger-outline btn-sm"
                          disabled={liveBusy}
                          onClick={() => {
                            setKickReason("");
                            setKickTarget(p);
                          }}
                        >
                          {t("kickPlayer")}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Player JSON lists CRUD */}
      <section class="panel">
        <div class="tab-strip" role="tablist">
          {LIST_TABS.map((tab) => (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={activeList === tab.id}
              class={
                activeList === tab.id
                  ? "tab-btn tab-btn-active mono"
                  : "tab-btn mono"
              }
              onClick={() => setActiveList(tab.id)}
            >
              <span>{t(tab.labelKey)}</span>
              {activeList === tab.id ? (
                <span class="nav-badge">{entries.length}</span>
              ) : null}
            </button>
          ))}
        </div>

        <form class="panel-body-tight stack-sm" onSubmit={handleAdd}>
          <div class="inline-form-row">
            {activeList === "banned-ips" ? (
              <>
                <div class="field">
                  <label class="field-label" for="ban-ip-input">
                    {t("ipOrCidr")}
                  </label>
                  <input
                    id="ban-ip-input"
                    type="text"
                    class="input input-sm mono"
                    placeholder="10.0.0.0/8"
                    value={ipInput}
                    onInput={(e) => setIpInput((e.target as HTMLInputElement).value)}
                  />
                </div>
                <div class="field">
                  <label class="field-label" for="ban-ip-reason">
                    {t("reason")}
                  </label>
                  <input
                    id="ban-ip-reason"
                    type="text"
                    class="input input-sm"
                    placeholder={t("kickReason")}
                    value={reasonInput}
                    onInput={(e) => setReasonInput((e.target as HTMLInputElement).value)}
                  />
                </div>
                <div class="field">
                  <label class="field-label" for="ban-ip-expires">
                    {t("expires")}
                  </label>
                  <input
                    id="ban-ip-expires"
                    type="text"
                    class="input input-sm mono"
                    value={expiresInput}
                    onInput={(e) => setExpiresInput((e.target as HTMLInputElement).value)}
                  />
                </div>
              </>
            ) : (
              <>
                <div class="field">
                  <label class="field-label" for="pl-name-input">
                    {t("playerName")}
                  </label>
                  <input
                    id="pl-name-input"
                    type="text"
                    class="input input-sm"
                    placeholder={t("playerNamePlaceholder")}
                    value={nameInput}
                    onInput={(e) => setNameInput((e.target as HTMLInputElement).value)}
                  />
                </div>
                <div class="field">
                  <label class="field-label" for="pl-uuid-input">
                    {t("uuidOptional")}
                  </label>
                  <input
                    id="pl-uuid-input"
                    type="text"
                    class="input input-sm mono"
                    placeholder={t("uuidPlaceholder")}
                    value={uuidInput}
                    onInput={(e) => setUuidInput((e.target as HTMLInputElement).value)}
                  />
                </div>
                {activeList === "ops" ? (
                  <>
                    <div class="field field-narrow">
                      <label class="field-label" for="op-level-select">
                        {t("opLevel")}
                      </label>
                      <select
                        id="op-level-select"
                        class="select select-sm"
                        value={opLevel}
                        onChange={(e) =>
                          setOpLevel(Number((e.target as HTMLSelectElement).value))
                        }
                      >
                        <option value={1}>1</option>
                        <option value={2}>2</option>
                        <option value={3}>3</option>
                        <option value={4}>4</option>
                      </select>
                    </div>
                    <label class="inline-check field-hint">
                      <input
                        type="checkbox"
                        class="checkbox"
                        checked={bypassLimit}
                        onChange={(e) =>
                          setBypassLimit((e.target as HTMLInputElement).checked)
                        }
                      />
                      <span>{t("bypassLimit")}</span>
                    </label>
                  </>
                ) : null}
                {activeList === "banned-players" ? (
                  <>
                    <div class="field">
                      <label class="field-label" for="ban-pl-reason">
                        {t("reason")}
                      </label>
                      <input
                        id="ban-pl-reason"
                        type="text"
                        class="input input-sm"
                        placeholder={t("kickReason")}
                        value={reasonInput}
                        onInput={(e) =>
                          setReasonInput((e.target as HTMLInputElement).value)
                        }
                      />
                    </div>
                    <div class="field">
                      <label class="field-label" for="ban-pl-expires">
                        {t("expires")}
                      </label>
                      <input
                        id="ban-pl-expires"
                        type="text"
                        class="input input-sm mono"
                        value={expiresInput}
                        onInput={(e) =>
                          setExpiresInput((e.target as HTMLInputElement).value)
                        }
                      />
                    </div>
                  </>
                ) : null}
              </>
            )}

            <button
              type="submit"
              class="btn btn-primary btn-sm"
              disabled={addBusy}
            >
              <IconPlus size={13} />
              <span>{t("addEntry")}</span>
            </button>
          </div>
          {formError ? (
            <p class="field-error" role="alert">
              {formError}
            </p>
          ) : null}
        </form>

        {entries.length > 0 ? (
          <div class="toolbar">
            <span class="field-hint tnum">
              {filteredEntries.length} / {entries.length}
            </span>
            <input
              type="search"
              class="input input-sm search-input-w"
              placeholder={t("filterListPlaceholder")}
              value={listFilter}
              onInput={(e) => setListFilter((e.target as HTMLInputElement).value)}
            />
          </div>
        ) : null}

        {listError ? (
          <div class="panel-body-tight">
            <div class="banner banner-danger" role="alert">
              <span class="banner-copy">
                <IconAlert size={15} />
                <span>{listError}</span>
              </span>
            </div>
          </div>
        ) : filteredEntries.length === 0 ? (
          <div class="empty-state">
            <p class="empty-desc">
              {listLoading
                ? t("loading")
                : entries.length > 0
                  ? t("noResults")
                  : t("noEntriesDesc")}
            </p>
          </div>
        ) : (
          <div class="table-wrap">
            <table class="table">
              <thead>
                {activeList === "whitelist" ? (
                  <tr>
                    <th>{t("colPlayer")}</th>
                    <th>{t("colUuid")}</th>
                    <th class="col-num">{t("colAction")}</th>
                  </tr>
                ) : activeList === "ops" ? (
                  <tr>
                    <th>{t("colPlayer")}</th>
                    <th>{t("colUuid")}</th>
                    <th class="col-num">{t("opLevel")}</th>
                    <th>{t("bypassLimit")}</th>
                    <th class="col-num">{t("colAction")}</th>
                  </tr>
                ) : activeList === "banned-players" ? (
                  <tr>
                    <th>{t("colPlayer")}</th>
                    <th>{t("colUuid")}</th>
                    <th>{t("reason")}</th>
                    <th>{t("colSource")}</th>
                    <th>{t("colCreated")}</th>
                    <th>{t("expires")}</th>
                    <th class="col-num">{t("colAction")}</th>
                  </tr>
                ) : (
                  <tr>
                    <th>{t("ipOrCidr")}</th>
                    <th>{t("reason")}</th>
                    <th>{t("colSource")}</th>
                    <th>{t("colCreated")}</th>
                    <th>{t("expires")}</th>
                    <th class="col-num">{t("colAction")}</th>
                  </tr>
                )}
              </thead>
              <tbody>
                {activeList === "whitelist"
                  ? (filteredEntries as WhitelistEntry[]).map((row) => (
                      <tr key={row.uuid || row.name}>
                        <td>{row.name}</td>
                        <td class="mono text-muted">{row.uuid}</td>
                        <td class="col-num">
                          <button
                            type="button"
                            class="btn btn-ghost btn-icon-sm text-danger"
                            aria-label={`${t("delete")} ${row.name}`}
                            onClick={() => void handleRemove(row.uuid || row.name)}
                          >
                            <IconTrash size={14} />
                          </button>
                        </td>
                      </tr>
                    ))
                  : activeList === "ops"
                    ? (filteredEntries as OpEntry[]).map((row) => (
                        <tr key={row.uuid || row.name}>
                          <td>{row.name}</td>
                          <td class="mono text-muted">{row.uuid}</td>
                          <td class="col-num tnum">{row.level}</td>
                          <td>{row.bypassesPlayerLimit ? t("yes") : t("no")}</td>
                          <td class="col-num">
                            <button
                              type="button"
                              class="btn btn-ghost btn-icon-sm text-danger"
                              aria-label={`${t("delete")} ${row.name}`}
                              onClick={() => void handleRemove(row.uuid || row.name)}
                            >
                              <IconTrash size={14} />
                            </button>
                          </td>
                        </tr>
                      ))
                    : activeList === "banned-players"
                      ? (filteredEntries as BannedPlayerEntry[]).map((row) => (
                          <tr key={row.uuid || row.name}>
                            <td>{row.name}</td>
                            <td class="mono text-muted">{row.uuid}</td>
                            <td class="text-secondary">{row.reason || "-"}</td>
                            <td class="text-muted">{row.source || "-"}</td>
                            <td class="tnum text-muted nowrap">
                              {formatDateTime(row.created)}
                            </td>
                            <td class="text-muted nowrap">
                              {formatExpires(row.expires)}
                            </td>
                            <td class="col-num">
                              <button
                                type="button"
                                class="btn btn-ghost btn-icon-sm text-danger"
                                aria-label={`${t("delete")} ${row.name}`}
                                onClick={() => void handleRemove(row.uuid || row.name)}
                              >
                                <IconTrash size={14} />
                              </button>
                            </td>
                          </tr>
                        ))
                      : (filteredEntries as BannedIpEntry[]).map((row) => (
                          <tr key={row.ip}>
                            <td class="mono">{row.ip}</td>
                            <td class="text-secondary">{row.reason || "-"}</td>
                            <td class="text-muted">{row.source || "-"}</td>
                            <td class="tnum text-muted nowrap">
                              {formatDateTime(row.created)}
                            </td>
                            <td class="text-muted nowrap">
                              {formatExpires(row.expires)}
                            </td>
                            <td class="col-num">
                              <button
                                type="button"
                                class="btn btn-ghost btn-icon-sm text-danger"
                                aria-label={`${t("delete")} ${row.ip}`}
                                onClick={() => void handleRemove(row.ip)}
                              >
                                <IconTrash size={14} />
                              </button>
                            </td>
                          </tr>
                        ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Kick confirm modal */}
      <Modal
        open={kickTarget !== null}
        title={kickTarget ? `${t("kickTitle")}: ${kickTarget.name}` : t("kickTitle")}
        onClose={() => !liveBusy && setKickTarget(null)}
        footer={
          <>
            <button
              type="button"
              class="btn btn-secondary"
              disabled={liveBusy}
              onClick={() => setKickTarget(null)}
            >
              {t("cancel")}
            </button>
            <button
              type="button"
              class="btn btn-danger"
              disabled={liveBusy}
              onClick={() => void handleKick()}
            >
              {t("kickPlayer")}
            </button>
          </>
        }
      >
        <div class="field">
          <label class="field-label" for="kick-reason-input">
            {t("kickReason")}
          </label>
          <input
            id="kick-reason-input"
            type="text"
            class="input"
            data-autofocus
            maxLength={200}
            value={kickReason}
            onInput={(e) => setKickReason((e.target as HTMLInputElement).value)}
          />
        </div>
      </Modal>
    </div>
  );
}
