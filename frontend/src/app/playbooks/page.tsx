import { SocShell } from "@/components/layout/SocShell";
import { PlaybooksConsoleView } from "@/components/playbooks/PlaybooksConsoleView";

export default function PlaybooksPage() {
  return (
    <SocShell
      activePath="/playbooks"
      title="Playbooks Declarativos SOAR"
      subtitle="Automação YAML/JSON com avaliação AND, modo Dry-Run seguro e simulação retroativa"
    >
      <PlaybooksConsoleView />
    </SocShell>
  );
}
