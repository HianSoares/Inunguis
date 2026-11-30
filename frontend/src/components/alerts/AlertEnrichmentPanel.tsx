"use client";

import { Building2, RefreshCw, ShieldAlert, ShieldCheck, UserCog } from "lucide-react";
import { useState } from "react";

import { formatRelativeTimePtBr, formatTimestampPtBr } from "@/components/alerts/AlertBadges";
import { enrichAlertIocs } from "@/lib/alerts-api";
import { ApiClientError } from "@/lib/api-client";
import type {
  AdIdentityContext,
  AlertDetail,
  IocVerdict,
  ThreatIntelIocResult,
} from "@/types/alerts";

interface AlertEnrichmentPanelProps {
  alert: AlertDetail;
  onEnriched: (updatedAlert: AlertDetail) => void;
}

const VERDICT_BADGE_CLASSES: Record<IocVerdict, string> = {
  malicious: "border-red-500/30 bg-red-500/10 text-red-400",
  suspicious: "border-amber-500/30 bg-amber-500/10 text-amber-400",
  benign: "border-emerald-500/25 bg-emerald-500/10 text-emerald-400",
  clean: "border-zinc-500/25 bg-zinc-500/10 text-zinc-300",
  skipped: "border-white/[0.08] bg-[#1A1E26] text-zinc-500",
};

const VERDICT_LABELS: Record<IocVerdict, string> = {
  malicious: "Malicioso",
  suspicious: "Suspeito",
  benign: "Benigno",
  clean: "Limpo",
  skipped: "Ignorado",
};

function getIocProviderBadges(ioc: ThreatIntelIocResult): Array<{ label: string; tone: string }> {
  const badges: Array<{ label: string; tone: string }> = [];
  const abuse = ioc.providers.abuseipdb;
  if (abuse && abuse.status === "ok" && abuse.abuse_confidence_score !== undefined) {
    const score = abuse.abuse_confidence_score;
    badges.push({
      label: `AbuseIPDB ${score}%`,
      tone:
        score >= 75
          ? "border-red-500/30 bg-red-500/10 text-red-400"
          : score >= 25
            ? "border-amber-500/30 bg-amber-500/10 text-amber-400"
            : "border-white/[0.08] bg-[#13161C] text-zinc-300",
    });
  } else if (abuse?.status === "rate_limited") {
    badges.push({
      label: "AbuseIPDB 429",
      tone: "border-amber-500/25 bg-amber-500/10 text-amber-300",
    });
  }

  const vt = ioc.providers.virustotal;
  if (vt && (vt.status === "ok" || vt.status === "not_found")) {
    const malicious = vt.malicious ?? 0;
    const total = vt.total_engines ?? 0;
    badges.push({
      label: `VT ${malicious}/${total}`,
      tone:
        malicious >= 3
          ? "border-red-500/30 bg-red-500/10 text-red-400"
          : malicious >= 1
            ? "border-amber-500/30 bg-amber-500/10 text-amber-400"
            : "border-white/[0.08] bg-[#13161C] text-zinc-300",
    });
  }

  const gn = ioc.providers.greynoise;
  if (gn && gn.status === "ok") {
    const classLabel = gn.riot ? "riot" : (gn.classification ?? "unknown");
    badges.push({
      label: `GreyNoise: ${classLabel}`,
      tone:
        gn.classification === "malicious"
          ? "border-red-500/30 bg-red-500/10 text-red-400"
          : gn.riot || gn.classification === "benign"
            ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-400"
            : "border-white/[0.08] bg-[#13161C] text-zinc-300",
    });
  }

  return badges;
}

function IdentityContextCard({ identity }: { identity: AdIdentityContext }) {
  const statusLabel =
    identity.enabled === null ? "Status N/D" : identity.enabled ? "Ativa" : "Desabilitada";

  return (
    <div className="rounded border border-white/[0.08] bg-[#09090B] p-3 text-xs">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-1.5">
            <UserCog className="h-3.5 w-3.5 text-zinc-400" strokeWidth={1.75} />
            <span className="font-mono font-semibold text-zinc-100">
              {identity.sam_account_name ?? identity.query}
            </span>
            {identity.display_name && (
              <span className="text-zinc-400">· {identity.display_name}</span>
            )}
          </div>
          {(identity.title || identity.department || identity.ou) && (
            <p className="mt-1 text-[11px] text-zinc-400">
              {[identity.title, identity.department, identity.ou].filter(Boolean).join(" · ")}
            </p>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {identity.is_privileged && (
            <span className="inline-flex items-center gap-1 rounded border border-amber-500/35 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-amber-300">
              <ShieldAlert className="h-3 w-3" strokeWidth={1.75} />
              <span>Privileged</span>
            </span>
          )}
          <span
            className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] ${
              identity.enabled === false
                ? "border-red-500/30 bg-red-500/10 text-red-400"
                : "border-emerald-500/25 bg-emerald-500/10 text-emerald-400"
            }`}
          >
            {statusLabel}
          </span>
        </div>
      </div>

      {identity.matched_privileged_groups.length > 0 && (
        <div className="mt-2 flex flex-wrap gap-1">
          {identity.matched_privileged_groups.map((groupName) => (
            <span
              key={groupName}
              className="rounded border border-amber-500/25 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] text-amber-300"
            >
              {groupName}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

export function AlertEnrichmentPanel({ alert, onEnriched }: AlertEnrichmentPanelProps) {
  const [isEnriching, setIsEnriching] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const ctx = alert.enrichment_context;
  const tiBlock = ctx?.threat_intel;
  const adBlock = ctx?.ad_context;
  const iocs = tiBlock?.iocs ?? [];
  const identities = adBlock?.identities ?? [];
  const riskFactors = ctx?.risk_factors ?? [];
  const bonusScore = alert.enrichment_bonus_score ?? 0;

  const handleEnrich = async (): Promise<void> => {
    setIsEnriching(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const response = await enrichAlertIocs(alert.id);
      onEnriched(response.alert);
      if (!response.threat_intel_enabled && !response.ad_enrichment_enabled) {
        setStatusMessage(
          "Enriquecimento executado sem consultas externas (THREAT_INTEL_ENABLED e AD_ENRICHMENT_ENABLED desligados).",
        );
      } else if (response.risk_score_after !== response.risk_score_before) {
        setStatusMessage(
          `IOCs e contexto AD atualizados. Risk Score ajustado de ${response.risk_score_before} para ${response.risk_score_after}.`,
        );
      } else {
        setStatusMessage("Enriquecimento concluído com sucesso (sem alteração no Risk Score).");
      }
    } catch (err: unknown) {
      setErrorMessage(
        err instanceof ApiClientError
          ? err.message
          : "Falha ao executar enriquecimento de IOCs.",
      );
    } finally {
      setIsEnriching(false);
    }
  };

  return (
    <section
      aria-label="Intel e Contexto"
      className="rounded-md border border-white/[0.08] bg-[#13161C] p-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-emerald-400" strokeWidth={1.75} />
            <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-200">
              Intel &amp; Contexto AD
            </h3>
            {bonusScore > 0 && (
              <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold tabular-nums text-amber-300">
                +{bonusScore} risco
              </span>
            )}
            {ctx?.enriched_at && (
              <span
                title={formatTimestampPtBr(ctx.enriched_at)}
                className="font-mono text-[10px] text-zinc-500"
              >
                atualizado {formatRelativeTimePtBr(ctx.enriched_at)}
              </span>
            )}
          </div>
          <p className="mt-1 text-xs text-zinc-400">
            Reputação de IOCs públicos (cache Redis 24h) e metadados somente leitura do Active Directory.
          </p>
        </div>

        <button
          type="button"
          disabled={isEnriching}
          onClick={() => void handleEnrich()}
          className="inline-flex items-center gap-1.5 rounded border border-white/[0.08] bg-[#1A1E26] px-2.5 py-1 text-xs font-medium text-zinc-200 transition hover:border-emerald-500/40 hover:text-emerald-300 disabled:cursor-not-allowed disabled:opacity-50"
        >
          <RefreshCw
            className={`h-3.5 w-3.5 ${isEnriching ? "animate-spin text-emerald-400" : ""}`}
            strokeWidth={1.75}
          />
          <span>{isEnriching ? "Enriquecendo..." : "Enriquecer IOCs"}</span>
        </button>
      </div>

      {errorMessage && (
        <div
          role="alert"
          className="mt-3 rounded border border-red-500/25 bg-red-500/10 px-3 py-2 text-xs text-red-300"
        >
          {errorMessage}
        </div>
      )}

      {statusMessage && (
        <div
          role="status"
          className="mt-3 rounded border border-emerald-500/25 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-300"
        >
          {statusMessage}
        </div>
      )}

      {riskFactors.length > 0 && (
        <div className="mt-3 rounded border border-amber-500/25 bg-amber-500/10 px-3 py-2 text-xs">
          <p className="font-semibold text-amber-300">Fatores de risco aplicados</p>
          <ul className="mt-1 list-inside list-disc space-y-0.5 text-amber-200/90">
            {riskFactors.map((factor) => (
              <li key={factor}>{factor}</li>
            ))}
          </ul>
        </div>
      )}

      {!ctx?.enriched_at && iocs.length === 0 && identities.length === 0 ? (
        <div className="mt-3 rounded border border-white/[0.08] bg-[#09090B] p-3 text-xs text-zinc-400">
          Nenhum enriquecimento executado para este alerta ainda. Clique em{" "}
          <span className="font-medium text-zinc-200">Enriquecer IOCs</span> para consultar
          reputação de Threat Intel e contexto AD.
        </div>
      ) : (
        <div className="mt-3 space-y-3">
          <div>
            <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
              Threat Intelligence ({iocs.length})
            </p>
            {iocs.length === 0 ? (
              <p className="rounded border border-white/[0.08] bg-[#09090B] px-3 py-2 text-xs text-zinc-500">
                Nenhum IOC consultável (IP público, domínio externo ou hash) ou provedores desabilitados.
              </p>
            ) : (
              <div className="divide-y divide-white/[0.06] overflow-hidden rounded border border-white/[0.08] bg-[#09090B]">
                {iocs.map((ioc) => {
                  const providerBadges = getIocProviderBadges(ioc);
                  const cachedAny = Boolean(
                    ioc.providers.abuseipdb?.cached ||
                      ioc.providers.virustotal?.cached ||
                      ioc.providers.greynoise?.cached,
                  );

                  return (
                    <div
                      key={`${ioc.entity_type}-${ioc.value}`}
                      className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs"
                    >
                      <div className="flex min-w-0 items-center gap-2">
                        <span className="rounded border border-white/[0.08] bg-[#13161C] px-1.5 py-0.5 font-mono text-[10px] uppercase text-zinc-400">
                          {ioc.entity_type}
                        </span>
                        <span className="truncate font-mono text-zinc-100">{ioc.value}</span>
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
                        {providerBadges.map((badge) => (
                          <span
                            key={badge.label}
                            className={`rounded border px-1.5 py-0.5 font-mono text-[10px] tabular-nums ${badge.tone}`}
                          >
                            {badge.label}
                          </span>
                        ))}
                        {cachedAny && (
                          <span className="rounded border border-white/[0.08] bg-[#13161C] px-1.5 py-0.5 font-mono text-[10px] text-zinc-500">
                            cache
                          </span>
                        )}
                        <span
                          className={`rounded border px-1.5 py-0.5 text-[10px] font-medium ${VERDICT_BADGE_CLASSES[ioc.verdict]}`}
                        >
                          {ioc.skipped_reason === "private_or_reserved_ip"
                            ? "IP Privado"
                            : VERDICT_LABELS[ioc.verdict]}
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          <div>
            <p className="mb-1.5 flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
              <Building2 className="h-3 w-3" strokeWidth={1.75} />
              <span>Contexto Active Directory ({identities.length})</span>
            </p>
            {identities.length === 0 ? (
              <p className="rounded border border-white/[0.08] bg-[#09090B] px-3 py-2 text-xs text-zinc-500">
                Nenhuma identidade ou estação resolvida no Active Directory.
              </p>
            ) : (
              <div className="space-y-2">
                {identities.map((identity) => (
                  <IdentityContextCard
                    key={`${identity.entity_type}-${identity.query}`}
                    identity={identity}
                  />
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
