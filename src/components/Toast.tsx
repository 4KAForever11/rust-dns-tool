import { RotateCcw, X } from "lucide-react";

export interface ToastAction {
  label: string;
  onClick: () => void;
}

export interface ToastMessage {
  id: number;
  kind: "ok" | "err" | "info";
  text: string;
  action?: ToastAction;
}

export function ToastStack({
  toasts,
  onDismiss,
}: {
  toasts: ToastMessage[];
  onDismiss: (id: number) => void;
}) {
  if (toasts.length === 0) return null;
  return (
    <div className="toast-stack" role="status" aria-live="polite">
      {toasts.map((t) => (
        <div key={t.id} className={`toast ${t.kind}`}>
          <span className="toast-text">{t.text}</span>
          {t.action && (
            <button
              type="button"
              className="toast-action-btn"
              onClick={(e) => {
                e.stopPropagation();
                t.action?.onClick();
                onDismiss(t.id);
              }}
            >
              <RotateCcw size={12} />
              <span>{t.action.label}</span>
            </button>
          )}
          <button
            type="button"
            className="toast-close-btn"
            aria-label="关闭通知"
            onClick={() => onDismiss(t.id)}
          >
            <X size={13} />
          </button>
        </div>
      ))}
    </div>
  );
}
