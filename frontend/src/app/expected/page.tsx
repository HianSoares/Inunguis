import { ExpectedBaselineView } from "@/components/alerts/ExpectedBaselineView";
import { SocShell } from "@/components/layout/SocShell";

export default function ExpectedQueuePage() {
  return (
    <SocShell
      activePath="/expected"
      title="Fila de Comportamento Esperado (Baseline)"
      subtitle="Alertas roteados pela Camada 1 com TTL obrigatório e reabertura imediata para triagem"
    >
      <ExpectedBaselineView />
    </SocShell>
  );
}
