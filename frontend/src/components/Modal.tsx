import type { ComponentChildren } from "preact";
import { useEffect, useRef } from "preact/hooks";
import { useI18n } from "../lib/i18n";
import { IconClose } from "./Icons";

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

function useDialogKeys(
  open: boolean,
  onClose: () => void,
  containerRef: { current: HTMLElement | null },
) {
  const prevFocus = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!open) return;
    prevFocus.current =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;

    const el = containerRef.current;
    if (el) {
      const target =
        el.querySelector<HTMLElement>("[data-autofocus]") ??
        el.querySelector<HTMLElement>(FOCUSABLE_SELECTOR);
      target?.focus();
    }

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
        return;
      }
      if (e.key === "Tab" && el) {
        const items = Array.from(el.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR));
        if (items.length === 0) return;
        const first = items[0];
        const last = items[items.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last?.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first?.focus();
        }
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      prevFocus.current?.focus();
    };
  }, [open, onClose, containerRef]);
}

export interface ModalProps {
  open: boolean;
  title: string;
  onClose: () => void;
  wide?: boolean;
  children: ComponentChildren;
  footer?: ComponentChildren;
}

export function Modal({ open, title, onClose, wide, children, footer }: ModalProps) {
  const { t } = useI18n();
  const boxRef = useRef<HTMLDivElement | null>(null);
  useDialogKeys(open, onClose, boxRef);

  if (!open) return null;

  return (
    <div
      class="scrim"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={boxRef}
        class={wide ? "modal modal-wide" : "modal"}
        role="dialog"
        aria-modal="true"
        aria-label={title}
      >
        <div class="modal-head">
          <h2 class="modal-title">{title}</h2>
          <button
            type="button"
            class="btn btn-ghost btn-icon-sm"
            aria-label={t("close")}
            onClick={onClose}
          >
            <IconClose size={16} />
          </button>
        </div>
        <div class="modal-body">{children}</div>
        {footer ? <div class="modal-foot">{footer}</div> : null}
      </div>
    </div>
  );
}

export interface DrawerProps {
  open: boolean;
  title: string;
  subtitle?: string;
  onClose: () => void;
  headerActions?: ComponentChildren;
  children: ComponentChildren;
  footer?: ComponentChildren;
}

export function Drawer({
  open,
  title,
  subtitle,
  onClose,
  headerActions,
  children,
  footer,
}: DrawerProps) {
  const { t } = useI18n();
  const boxRef = useRef<HTMLDivElement | null>(null);
  useDialogKeys(open, onClose, boxRef);

  if (!open) return null;

  return (
    <div
      class="drawer-scrim"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={boxRef}
        class="drawer"
        role="dialog"
        aria-modal="true"
        aria-label={title}
      >
        <div class="modal-head">
          <div class="truncate">
            <h2 class="modal-title mono truncate">{title}</h2>
            {subtitle ? <div class="panel-subtitle">{subtitle}</div> : null}
          </div>
          <div class="toolbar-group">
            {headerActions}
            <button
              type="button"
              class="btn btn-ghost btn-icon-sm"
              aria-label={t("close")}
              onClick={onClose}
            >
              <IconClose size={16} />
            </button>
          </div>
        </div>
        {children}
        {footer ? <div class="modal-foot">{footer}</div> : null}
      </div>
    </div>
  );
}
