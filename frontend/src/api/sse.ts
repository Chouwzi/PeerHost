import { SSE_EVENT_NAMES, type SseEventName } from "./types";

export type SseConnectionState = "connecting" | "open" | "reconnecting" | "closed";

export interface IncomingSseEvent {
  id: string;
  event: SseEventName;
  ts: string;
  data: Record<string, unknown>;
}

type EventListener = (evt: IncomingSseEvent) => void;
type StateListener = (state: SseConnectionState) => void;

const SSE_URL = "/admin/api/events";

/**
 * Single shared EventSource connection for the entire authenticated admin session.
 * Native EventSource sends `Last-Event-ID` automatically on browser reconnects.
 * If the stream closes permanently (e.g. server restart), reconnects with bounded backoff.
 */
export class AdminEventStream {
  private source: EventSource | null = null;
  private retryTimer: number | null = null;
  private attempt = 0;
  private started = false;
  private lastEventId = "";
  private state: SseConnectionState = "closed";
  private readonly eventListeners = new Set<EventListener>();
  private readonly stateListeners = new Set<StateListener>();

  start(): void {
    if (this.started) return;
    this.started = true;
    this.attempt = 0;
    this.connect();
  }

  stop(): void {
    this.started = false;
    if (this.retryTimer !== null) {
      window.clearTimeout(this.retryTimer);
      this.retryTimer = null;
    }
    if (this.source) {
      this.source.close();
      this.source = null;
    }
    this.setState("closed");
  }

  getState(): SseConnectionState {
    return this.state;
  }

  getLastEventId(): string {
    return this.lastEventId;
  }

  subscribe(listener: EventListener): () => void {
    this.eventListeners.add(listener);
    return () => {
      this.eventListeners.delete(listener);
    };
  }

  subscribeState(listener: StateListener): () => void {
    this.stateListeners.add(listener);
    listener(this.state);
    return () => {
      this.stateListeners.delete(listener);
    };
  }

  private setState(next: SseConnectionState): void {
    if (this.state === next) return;
    this.state = next;
    for (const fn of this.stateListeners) {
      fn(next);
    }
  }

  private connect(): void {
    if (!this.started) return;
    if (this.source) {
      this.source.close();
      this.source = null;
    }

    this.setState(this.attempt === 0 ? "connecting" : "reconnecting");
    const es = new EventSource(SSE_URL);
    this.source = es;

    es.onopen = () => {
      this.attempt = 0;
      this.setState("open");
    };

    for (const name of SSE_EVENT_NAMES) {
      es.addEventListener(name, (raw) => {
        const msg = raw as MessageEvent<string>;
        if (msg.lastEventId) {
          this.lastEventId = msg.lastEventId;
        }
        let parsed: Record<string, unknown> = {};
        if (typeof msg.data === "string" && msg.data.length > 0) {
          try {
            const val: unknown = JSON.parse(msg.data);
            parsed = val && typeof val === "object" ? (val as Record<string, unknown>) : { value: val };
          } catch {
            parsed = { line: msg.data };
          }
        }
        const ts =
          typeof parsed.ts === "string" && parsed.ts
            ? parsed.ts
            : new Date().toISOString();
        const evt: IncomingSseEvent = {
          id: msg.lastEventId || `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
          event: name,
          ts,
          data: parsed,
        };
        for (const fn of this.eventListeners) {
          fn(evt);
        }
      });
    }

    es.onerror = () => {
      if (!this.started) return;
      if (es.readyState === EventSource.CLOSED) {
        this.source = null;
        this.scheduleReconnect();
      } else {
        this.setState("reconnecting");
      }
    };
  }

  private scheduleReconnect(): void {
    if (!this.started || this.retryTimer !== null) return;
    this.setState("reconnecting");
    const delayMs = Math.min(15_000, 1_000 * 2 ** Math.min(this.attempt, 4));
    this.attempt += 1;
    this.retryTimer = window.setTimeout(() => {
      this.retryTimer = null;
      this.connect();
    }, delayMs);
  }
}

export const eventStream = new AdminEventStream();
