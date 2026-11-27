import { TriageInboxView } from "@/components/alerts/TriageInboxView";
import { SocShell } from "@/components/layout/SocShell";

export default function InboxPage() {
  return (
    <SocShell
      activePath="/inbox"
      title="Inbox de Triagem"
      subtitle="Fila priorizada por Risk Score dinâmico (QRadar, Trend V1 e Wazuh)"
    >
      <TriageInboxView />
    </SocShell>
  );
}
