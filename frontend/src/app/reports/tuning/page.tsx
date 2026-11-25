import { SocShell } from "@/components/layout/SocShell";
import { TuningReportView } from "@/components/reports/TuningReportView";

export default function TuningReportPage() {
  return (
    <SocShell
      activePath="/reports/tuning"
      title="Relatório de Tuning na Origem"
      subtitle="Ranking de regras ruidosas (QRadar, Trend Vision One e Wazuh) com economia estimada e exportação CSV/JSON segura"
    >
      <TuningReportView />
    </SocShell>
  );
}
