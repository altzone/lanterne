// Notifications internes.
import { CircleAlert, CircleCheck, Info, X } from "lucide-react";
import { dismissToast, useStore } from "../store";
import { t } from "../i18n";

export function Toasts() {
  const toasts = useStore((s) => s.toasts);
  return (
    <div className="toasts" aria-live="polite">
      {toasts.map((x) => (
        <div key={x.id} className={`toast toast-${x.kind}`} role={x.kind === "error" ? "alert" : "status"}>
          <span className="toast-icon">
            {x.kind === "error" ? <CircleAlert size={16} /> : x.kind === "success" ? <CircleCheck size={16} /> : <Info size={16} />}
          </span>
          <div className="toast-text">
            <strong>{x.title}</strong>
            {x.body && <span>{x.body}</span>}
          </div>
          <button type="button" className="toast-close" aria-label={t("action.close")} onClick={() => dismissToast(x.id)}>
            <X size={14} />
          </button>
        </div>
      ))}
    </div>
  );
}
