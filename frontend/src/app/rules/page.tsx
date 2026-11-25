import { SocShell } from "@/components/layout/SocShell";
import { RulesGovernanceView } from "@/components/rules/RulesGovernanceView";

export default function LearnedRulesPage() {
  return (
    <SocShell
      activePath="/rules"
      title="Governança de Regras Aprendidas (Camada 1)"
      subtitle="Aprovação N2/Engineering com TTL obrigatório (30/60/90d), limiares de spike e revogação auditável"
    >
      <RulesGovernanceView />
    </SocShell>
  );
}
