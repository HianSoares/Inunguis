import { SocShell } from "@/components/layout/SocShell";
import { SystemStatusDashboard } from "@/components/status/SystemStatusDashboard";

export default function HomePage() {
  return (
    <SocShell
      activePath="/"
      title="Saúde da Plataforma"
      subtitle="Prontidão local de FastAPI, PostgreSQL 16 (pgvector) e Redis 7"
    >
      <SystemStatusDashboard />
    </SocShell>
  );
}
