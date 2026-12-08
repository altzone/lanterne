// Boîtes de dialogue : ping continu, traceroute, connexion SSH.
import { useState } from "react";
import { api } from "../api";
import { setState, useStore } from "../store";
import { t } from "../i18n";
import { run } from "../lib/util";
import { Button, Modal } from "./ui";
import { PingPanel, TracePanel } from "./NetPanels";

const close = () => setState({ dialog: null });

function PingDialog({ ip, name }: { ip: string; name?: string }) {
  return (
    <Modal title={t("ping.title", { ip }) + (name ? ` · ${name}` : "")} onClose={close} width={580}>
      <PingPanel ip={ip} />
    </Modal>
  );
}

function TraceDialog({ ip, name }: { ip: string; name?: string }) {
  return (
    <Modal title={t("trace.title", { ip }) + (name ? ` · ${name}` : "")} onClose={close} width={520}>
      <TracePanel ip={ip} />
    </Modal>
  );
}

function SSHDialog({ ip, name }: { ip: string; name?: string }) {
  const [user, setUser] = useState(() => localStorage.getItem("lanterne.sshUser") ?? "");
  const submit = async () => {
    localStorage.setItem("lanterne.sshUser", user.trim());
    await run(api.openSSH(ip, user.trim()));
    close();
  };
  return (
    <Modal
      title={`SSH · ${name || ip}`}
      onClose={close}
      width={400}
      footer={
        <>
          <Button onClick={close}>{t("action.cancel")}</Button>
          <Button variant="primary" onClick={submit}>
            {t("action.open")}
          </Button>
        </>
      }
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <label className="field">
          <span className="field-label">{t("action.ssh.user")}</span>
          <input type="text" autoFocus spellCheck={false} value={user} placeholder="root" onChange={(e) => setUser(e.target.value)} />
        </label>
        <p className="dim mono small">ssh {user.trim() ? `${user.trim()}@` : ""}{ip}</p>
      </form>
    </Modal>
  );
}

export function Dialogs() {
  const dialog = useStore((s) => s.dialog);
  if (!dialog) return null;
  if (dialog.kind === "ping") return <PingDialog ip={dialog.ip} name={dialog.name} />;
  if (dialog.kind === "trace") return <TraceDialog ip={dialog.ip} name={dialog.name} />;
  return <SSHDialog ip={dialog.ip} name={dialog.name} />;
}
