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
      title="Detalhe do Alerta & Triagem"
      subtitle="Inspeção OCSF, entidades vinculadas, histórico e encerramento auditado"
    >
      <AlertDetailView alertId={id} />
    </SocShell>
  );
}
