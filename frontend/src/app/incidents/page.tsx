import { IncidentsListView } from "@/components/incidents/IncidentsListView";
import { SocShell } from "@/components/layout/SocShell";

export default function IncidentsPage() {
  return (
    <SocShell
      activePath="/incidents"
      title="Incidentes Cross-Tool"
      subtitle="Correlação temporal multi-ferramenta por entidade pivô"
    >
      <IncidentsListView />
    </SocShell>
  );
}
