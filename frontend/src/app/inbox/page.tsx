import { TriageInboxView } from "@/components/alerts/TriageInboxView";
import { SocShell } from "@/components/layout/SocShell";

export default function InboxPage() {
  return (
    <SocShell
      activePath="/inbox"
      title="Inbox de Triagem Priorizada"
      subtitle="Alertas ordenados por Risk Score dinâmico (QRadar, Trend Vision One e Wazuh)"
    >
      <TriageInboxView />
    </SocShell>
  );
}
