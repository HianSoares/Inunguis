import { SocShell } from "@/components/layout/SocShell";
import { SocMetricsDashboard } from "@/components/metrics/SocMetricsDashboard";

export default function SocMetricsPage() {
  return (
    <SocShell
      activePath="/metrics"
      title="Métricas Operacionais SOC"
      subtitle="MTTA, MTTR, eficiência de triagem por analista e regras candidatas a tuning"
    >
      <SocMetricsDashboard />
    </SocShell>
  );
}
