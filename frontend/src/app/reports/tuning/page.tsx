import { SocShell } from "@/components/layout/SocShell";
import { TuningReportView } from "@/components/reports/TuningReportView";

export default function TuningReportPage() {
  return (
    <SocShell
      activePath="/reports/tuning"
      title="Analytics de Tuning na Origem"
      subtitle="Regras ruidosas em QRadar, Trend V1 e Wazuh com exportação CSV/JSON segura"
    >
      <TuningReportView />
    </SocShell>
  );
}
