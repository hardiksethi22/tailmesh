import React, { useEffect, useState } from 'react';
import { Check, AlertCircle } from 'lucide-react';
import { subscribeClipboardToasts, type ClipboardToastEvent } from '../utils/clipboard';

export const ClipboardToast: React.FC = () => {
  const [toast, setToast] = useState<ClipboardToastEvent | null>(null);

  useEffect(() => {
    let timer: number | null = null;
    const unsub = subscribeClipboardToasts((event) => {
      setToast(event);
      if (timer !== null) window.clearTimeout(timer);
      timer = window.setTimeout(() => setToast(null), 2200);
    });
    return () => {
      unsub();
      if (timer !== null) window.clearTimeout(timer);
    };
  }, []);

  if (!toast) return null;

  return (
    <div
      role="status"
      aria-live="polite"
      className="fixed bottom-4 left-1/2 -translate-x-1/2 z-[110] pointer-events-none px-4"
    >
      <div
        className={`animate-popover-in inline-flex items-center gap-2 rounded-full border px-3.5 py-2 text-xs font-medium shadow-xl ${
          toast.success ? 'pill-ok glass-popover' : 'pill-err glass-popover'
        }`}
      >
        {toast.success ? (
          <Check className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        ) : (
          <AlertCircle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        )}
        <span>{toast.message}</span>
      </div>
    </div>
  );
};
