import { ExpectedBaselineView } from "@/components/alerts/ExpectedBaselineView";
import { SocShell } from "@/components/layout/SocShell";

export default function ExpectedQueuePage() {
  return (
    <SocShell
      activePath="/expected"
      title="Baseline Esperado"
      subtitle="Alertas suprimidos pela Camada 1 com TTL obrigatório e reabertura rápida"
    >
      <ExpectedBaselineView />
    </SocShell>
  );
}
