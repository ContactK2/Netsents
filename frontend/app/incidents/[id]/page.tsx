import { notFound } from "next/navigation";
import Link from "next/link";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { SeverityBadge } from "@/components/ThreatBadge";
import { Incident } from "@/components/IncidentCard";
import { format } from "date-fns";
import clsx from "clsx";

const API_URL = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

async function getIncident(id: string): Promise<Incident | null> {
  try {
    const res = await fetch(`${API_URL}/incidents/${id}`, { cache: "no-store" });
    if (res.status === 404) return null;
    if (!res.ok) throw new Error("fetch failed");
    return res.json();
  } catch {
    return null;
  }
}

export default async function IncidentDetailPage({ params }: { params: { id: string } }) {
  const incident = await getIncident(params.id);
  if (!incident) notFound();

  return (
    <div className="max-w-3xl mx-auto space-y-5">

      {/* ── Back link ── */}
      <Link
        href="/incidents"
        className="inline-flex items-center gap-2 text-[10px] tracking-[0.18em] uppercase text-ops-dim hover:text-ops-amber transition-colors"
      >
        ← BACK TO INCIDENT LOG
      </Link>

      {/* ── Header card ── */}
      <div className="panel-border panel-corners">

        {/* Title bar */}
        <div className="px-5 py-2.5 border-b border-ops-border flex items-center justify-between bg-ops-row/40">
          <span className="text-[10px] tracking-[0.25em] uppercase text-ops-dim">
            [ INCIDENT REPORT // #{incident.id} ]
          </span>
          <span className="text-[10px] font-mono text-ops-dim">
            {format(new Date(incident.created_at), "yyyy-MM-dd HH:mm:ss")}
          </span>
        </div>

        <div className="p-5 space-y-5">

          {/* Attack title + IP column */}
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <div className="flex items-center gap-3 mb-2.5">
                <SeverityBadge severity={incident.severity} />
                {incident.ip_country && (
                  <span className="text-[10px] font-mono text-ops-dim tracking-widest">
                    [{incident.ip_country}]
                  </span>
                )}
              </div>
              <h1 className="text-xl font-bold tracking-[0.1em] uppercase text-glow">
                {incident.attack_type}
              </h1>
            </div>

            <div className="text-right text-[11px] font-mono space-y-2.5">
              {incident.src_ip && (
                <div>
                  <div className="text-[10px] text-ops-dim tracking-[0.18em] uppercase mb-0.5">SOURCE</div>
                  <div className="text-ops-threat text-glow-threat">{incident.src_ip}</div>
                </div>
              )}
              {incident.dst_port && (
                <div>
                  <div className="text-[10px] text-ops-dim tracking-[0.18em] uppercase mb-0.5">DST PORT</div>
                  <div className="text-ops-amber">{incident.dst_port}</div>
                </div>
              )}
            </div>
          </div>

          {/* IP enrichment */}
          {(incident.ip_country || incident.abuse_confidence_score != null) && (
            <div className="border border-ops-border bg-ops-row/40 p-3 flex flex-wrap gap-6 text-[11px] font-mono">
              {incident.ip_country && (
                <div>
                  <div className="text-[10px] text-ops-dim tracking-[0.18em] uppercase mb-0.5">GEO</div>
                  <div className="text-ops-amber">{incident.ip_country}</div>
                </div>
              )}
              {incident.abuse_confidence_score != null && (
                <div>
                  <div className="text-[10px] text-ops-dim tracking-[0.18em] uppercase mb-0.5">ABUSEIPDB</div>
                  <div
                    className={clsx(
                      incident.abuse_confidence_score > 80
                        ? "text-ops-threat text-glow-threat font-bold"
                        : incident.abuse_confidence_score > 40
                        ? "text-orange-400"
                        : "text-ops-amber",
                    )}
                  >
                    {incident.abuse_confidence_score}%
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Summary */}
          {incident.summary && (
            <div>
              <p className="text-[10px] tracking-[0.22em] uppercase text-ops-dim mb-2">// SUMMARY</p>
              <p className="text-[12px] text-ops-amber/80 leading-relaxed">{incident.summary}</p>
            </div>
          )}

          {/* Recommended actions */}
          {incident.recommended_actions && incident.recommended_actions.length > 0 && (
            <div>
              <p className="text-[10px] tracking-[0.22em] uppercase text-ops-dim mb-2">
                // RECOMMENDED ACTIONS
              </p>
              <div className="border border-ops-border bg-ops-panel/40 p-3">
                <ol className="space-y-1.5">
                  {incident.recommended_actions.map((action, i) => (
                    <li key={i} className="text-[11px] text-ops-amber flex gap-2.5">
                      <span className="text-ops-dim font-mono flex-shrink-0 tabular-nums">
                        {String(i + 1).padStart(2, "0")}.
                      </span>
                      {action}
                    </li>
                  ))}
                </ol>
              </div>
            </div>
          )}

        </div>
      </div>

      {/* ── Full agent report ── */}
      <div className="panel-border panel-corners">
        <div className="px-5 py-2.5 border-b border-ops-border bg-ops-row/40 flex items-center gap-2.5">
          <span className="text-[10px] tracking-[0.25em] uppercase text-ops-dim">
            [ AGENT ANALYSIS REPORT ]
          </span>
        </div>
        <div className="p-5 report-content">
          <ReactMarkdown remarkPlugins={[remarkGfm]}>
            {incident.report_markdown}
          </ReactMarkdown>
        </div>
      </div>

    </div>
  );
}
