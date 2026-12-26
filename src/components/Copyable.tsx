import { Check, Copy } from "lucide-react";
import { useState } from "react";

interface CopyableProps {
  value: string;
  display?: string;
  className?: string;
  onCopied?: (value: string) => void;
  titlePrefix?: string;
}

export function Copyable({
  value,
  display,
  className,
  onCopied,
  titlePrefix = "点击复制",
}: CopyableProps) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async (e: React.MouseEvent) => {
    e.stopPropagation();
    // If user actively dragged to highlight a substring, let them select normally
    const sel = window.getSelection()?.toString();
    if (sel && sel.length > 0) return;

    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      onCopied?.(value);
      window.setTimeout(() => setCopied(false), 1200);
    } catch {
      // Fallback for restricted clipboard contexts
      const ta = document.createElement("textarea");
      ta.value = value;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
      setCopied(true);
      onCopied?.(value);
      window.setTimeout(() => setCopied(false), 1200);
    }
  };

  return (
    <span
      className={`copyable selectable-data${className ? ` ${className}` : ""}`}
      onClick={handleCopy}
      title={`${titlePrefix}: ${value}`}
      role="button"
      tabIndex={0}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          void handleCopy(e as unknown as React.MouseEvent);
        }
      }}
    >
      <span className="copyable-text">{display ?? value}</span>
      <span
        className={`copyable-icon${copied ? " copied" : ""}`}
        aria-hidden="true"
      >
        {copied ? <Check size={12} /> : <Copy size={12} />}
      </span>
    </span>
  );
}
