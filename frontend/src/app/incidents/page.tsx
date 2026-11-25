import { IncidentsListView } from "@/components/incidents/IncidentsListView";
import { SocShell } from "@/components/layout/SocShell";

export default function IncidentsPage() {
  return (
    <SocShell
      activePath="/incidents"
      title="Incidentes Correlacionados Cross-Tool"
      subtitle="Visão unificada de ataques correlacionados entre QRadar, Trend Vision One e Wazuh"
    >
      <IncidentsListView />
    </SocShell>
  );
}
