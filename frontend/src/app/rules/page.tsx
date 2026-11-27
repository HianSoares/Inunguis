import { SocShell } from "@/components/layout/SocShell";
import { RulesGovernanceView } from "@/components/rules/RulesGovernanceView";

export default function LearnedRulesPage() {
  return (
    <SocShell
      activePath="/rules"
      title="Regras Aprendidas (Camada 1)"
      subtitle="Aprovação N2/Engineering com TTL (30/60/90d), limiares de spike e revogação"
    >
      <RulesGovernanceView />
    </SocShell>
  );
}
