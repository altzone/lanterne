// Dernier rempart de l'interface : une erreur d'affichage ne laisse pas une
// fenêtre vide, elle montre ce qui s'est passé et le consigne côté moteur.
import { Component, type ErrorInfo, type ReactNode } from "react";
import { api } from "../api";

interface State {
  error: Error | null;
  stack: string;
}

function isFrench(): boolean {
  return (document.documentElement.lang || navigator.language || "fr").toLowerCase().startsWith("fr");
}

export class ErrorBoundary extends Component<{ children: ReactNode }, State> {
  state: State = { error: null, stack: "" };

  static getDerivedStateFromError(error: Error): Partial<State> {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    const stack = `${error.stack ?? ""}\n${info.componentStack ?? ""}`.trim();
    this.setState({ stack });
    reportClientError(error.message || String(error), stack);
  }

  render() {
    const { error, stack } = this.state;
    if (!error) return this.props.children;
    const fr = isFrench();
    const text = `${error.name}: ${error.message}\n${stack}`;
    return (
      <div className="fatal">
        <h1>{fr ? "L'affichage a rencontré une erreur" : "The display ran into an error"}</h1>
        <p>
          {fr
            ? "Le scan en cours n'est pas perdu : le moteur continue de tourner. Copiez ce rapport pour le transmettre, puis rechargez l'affichage."
            : "The running scan is not lost: the engine keeps going. Copy this report to pass it on, then reload the display."}
        </p>
        <div className="fatal-actions">
          <button type="button" className="btn btn-primary" onClick={() => void navigator.clipboard?.writeText(text)}>
            <span>{fr ? "Copier le rapport" : "Copy report"}</span>
          </button>
          <button type="button" className="btn btn-default" onClick={() => window.location.reload()}>
            <span>{fr ? "Recharger l'affichage" : "Reload the display"}</span>
          </button>
        </div>
        <pre className="fatal-trace selectable">{text}</pre>
      </div>
    );
  }
}

const reported = new Set<string>();

/** Consigne une erreur de l'interface dans le journal du moteur (une fois par message). */
export function reportClientError(message: string, stack: string) {
  const key = message.slice(0, 200);
  if (reported.has(key) || reported.size > 20) return;
  reported.add(key);
  api.reportClientError(message.slice(0, 2000), stack.slice(0, 8000)).catch(() => undefined);
}

/** Capte les erreurs qui échappent à React (gestionnaires d'événements, promesses). */
export function installGlobalErrorHandlers() {
  window.addEventListener("error", (e) => {
    reportClientError(e.message || "erreur", e.error?.stack ?? `${e.filename}:${e.lineno}:${e.colno}`);
  });
  window.addEventListener("unhandledrejection", (e) => {
    const r = e.reason;
    reportClientError(r?.message ?? String(r), r?.stack ?? "");
  });
}
