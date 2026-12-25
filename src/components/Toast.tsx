export interface ToastMessage {
  id: number;
  kind: "ok" | "err" | "info";
  text: string;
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
        <div
          key={t.id}
          className={`toast ${t.kind}`}
          onClick={() => onDismiss(t.id)}
        >
          <span>{t.text}</span>
        </div>
      ))}
    </div>
  );
}
