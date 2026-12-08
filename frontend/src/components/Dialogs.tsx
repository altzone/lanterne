// Boîtes de dialogue : ping continu, traceroute.
import { setState, useStore } from "../store";
import { t } from "../i18n";
import { Modal } from "./ui";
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

export function Dialogs() {
  const dialog = useStore((s) => s.dialog);
  if (!dialog) return null;
  if (dialog.kind === "ping") return <PingDialog ip={dialog.ip} name={dialog.name} />;
  return <TraceDialog ip={dialog.ip} name={dialog.name} />;
}
