import { AlertDetailView } from "@/components/alerts/AlertDetailView";
import { SocShell } from "@/components/layout/SocShell";

interface AlertDetailPageProps {
  params: Promise<{ id: string }>;
}

export default async function AlertDetailPage({ params }: AlertDetailPageProps) {
  const { id } = await params;

  return (
    <SocShell
      activePath="/inbox"
      title="Inspeção de Alerta"
      subtitle="OCSF, entidades vinculadas, precedentes pgvector e trilha auditada"
    >
      <AlertDetailView alertId={id} />
    </SocShell>
  );
}
