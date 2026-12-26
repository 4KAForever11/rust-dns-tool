import { X } from "lucide-react";
import { useEffect } from "react";

interface DetailDrawerProps {
  open: boolean;
  title: string;
  subtitle?: string;
  badge?: React.ReactNode;
  onClose: () => void;
  footer?: React.ReactNode;
  children: React.ReactNode;
}

export function DetailDrawer({
  open,
  title,
  subtitle,
  badge,
  onClose,
  footer,
  children,
}: DetailDrawerProps) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="drawer-overlay"
      role="dialog"
      aria-modal="true"
      aria-label={title}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <aside className="detail-drawer">
        <div className="detail-drawer-head">
          <div style={{ minWidth: 0 }}>
            <div className="detail-drawer-title-row">
              <h2 className="detail-drawer-title">{title}</h2>
              {badge}
            </div>
            {subtitle && <div className="detail-drawer-sub">{subtitle}</div>}
          </div>
          <button
            type="button"
            className="tb-icon-btn"
            aria-label="关闭详情"
            onClick={onClose}
          >
            <X size={15} />
          </button>
        </div>

        <div className="detail-drawer-body">{children}</div>

        {footer && <div className="detail-drawer-foot">{footer}</div>}
      </aside>
    </div>
  );
}
