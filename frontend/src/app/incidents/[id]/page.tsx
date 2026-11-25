import { IncidentDetailView } from "@/components/incidents/IncidentDetailView";
import { SocShell } from "@/components/layout/SocShell";

interface IncidentDetailPageProps {
  params: Promise<{ id: string }>;
}

export default async function IncidentDetailPage({ params }: IncidentDetailPageProps) {
  const { id } = await params;

  return (
    <SocShell
      activePath="/incidents"
      title="Timeline & Triagem de Incidente"
      subtitle="Eventos correlacionados multi-ferramenta, entidades pivô e propagação auditável"
    >
      <IncidentDetailView incidentId={id} />
    </SocShell>
  );
}
