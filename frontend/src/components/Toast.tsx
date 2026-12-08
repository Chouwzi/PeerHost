import { createContext } from "preact";
import { useContext } from "preact/hooks";
import { useI18n } from "../lib/i18n";
import { IconClose } from "./Icons";

export type ToastTone = "ok" | "warn" | "danger" | "info";

export interface ToastItem {
  id: number;
  tone: ToastTone;
  message: string;
}

export interface ToastContextValue {
  push: (tone: ToastTone, message: string) => void;
}

export const ToastContext = createContext<ToastContextValue>({
  push: () => {},
});

export function useToast(): ToastContextValue {
  return useContext(ToastContext);
}

export function ToastStack({
  items,
  onDismiss,
}: {
  items: ToastItem[];
  onDismiss: (id: number) => void;
}) {
  const { t } = useI18n();
  return (
    <div class="toast-stack" role="region" aria-live="polite" aria-atomic="false">
      {items.map((item) => (
        <div key={item.id} class={`toast toast-${item.tone}`}>
          <span>{item.message}</span>
          <button
            type="button"
            class="btn btn-ghost btn-icon-sm"
            aria-label={t("close")}
            onClick={() => onDismiss(item.id)}
          >
            <IconClose size={14} />
          </button>
        </div>
      ))}
    </div>
  );
}
