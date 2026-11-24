import { SocShell } from "@/components/layout/SocShell";
import { SystemStatusDashboard } from "@/components/status/SystemStatusDashboard";

export default function HomePage() {
  return (
    <SocShell>
      <SystemStatusDashboard />
    </SocShell>
  );
}
