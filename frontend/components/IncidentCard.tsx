"use client";

import { useState } from "react";
import Link from "next/link";
import { formatDistanceToNow } from "date-fns";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import clsx from "clsx";
import { SeverityBadge } from "./ThreatBadge";

export interface Incident {
  id: number;
  traffic_log_id: number;
  created_at: string;
  src_ip: string | null;
  dst_port: number | null;
  attack_type: string;
  severity: "Low" | "Medium" | "High" | "Critical";
  abuse_confidence_score: number | null;
  ip_country: string | null;
  report_markdown: string;
  summary: string | null;
  recommended_actions: string[] | null;
}

const LEFT_BORDER: Record<Incident["severity"], string> = {
  Low:      "border-l-yellow-600/50",
  Medium:   "border-l-orange-500/50",
  High:     "border-l-red-500/60",
  Critical: "border-l-ops-threat",
};

export default function IncidentCard({
  incident,
  expanded = false,
}: {
  incident: Incident;
  expanded?: boolean;
}) {
  const [open, setOpen] = useState(expanded);

  return (
    <div className={clsx("panel-border border-l-2 transition-all", LEFT_BORDER[incident.severity])}>

      {/* ── Header row ── */}
      <div
        className="flex items-center justify-between px-3 py-2 cursor-pointer select-none hover:bg-ops-amber/[0.03] transition-colors"
        onClick={() => setOpen((o) => !o)}
      >
        <div className="flex items-center gap-2 min-w-0">
          <SeverityBadge severity={incident.severity} />
          <span className="font-mono text-[11px] text-ops-amber uppercase tracking-wide truncate">
            {incident.attack_type}
          </span>
          {incident.src_ip && (
            <span className="hidden sm:inline text-[10px] font-mono text-ops-dim whitespace-nowrap">
              {incident.src_ip}{incident.dst_port ? `:${incident.dst_port}` : ""}
            </span>
          )}
          {incident.ip_country && (
            <span className="hidden lg:inline text-[10px] text-ops-dim tracking-widest">
              [{incident.ip_country}]
            </span>
          )}
        </div>

        <div className="flex items-center gap-3 flex-shrink-0 ml-2">
          {incident.abuse_confidence_score != null && incident.abuse_confidence_score > 0 && (
            <span
              className={clsx(
                "hidden md:inline text-[10px] font-mono tracking-wide",
                incident.abuse_confidence_score > 80
                  ? "text-ops-threat"
                  : incident.abuse_confidence_score > 40
                  ? "text-orange-400"
                  : "text-ops-dim",
              )}
            >
              ADB:{incident.abuse_confidence_score}%
            </span>
          )}
          <span className="text-[10px] text-ops-dim whitespace-nowrap">
            #{incident.id} · {formatDistanceToNow(new Date(incident.created_at), { addSuffix: true })}
          </span>
          <span className={clsx("text-ops-dim text-xs transition-transform duration-200", open && "rotate-180")}>
            ▾
          </span>
        </div>
      </div>

      {/* ── Summary preview (collapsed) ── */}
      {incident.summary && !open && (
        <p className="px-3 pb-2 text-[10px] text-ops-dim leading-relaxed line-clamp-2">
          // {incident.summary}
        </p>
      )}

      {/* ── Expanded body ── */}
      {open && (
        <div className="border-t border-ops-border px-3 py-3 space-y-3">

          {/* Recommended actions */}
          {incident.recommended_actions && incident.recommended_actions.length > 0 && (
            <div className="border border-ops-border bg-ops-panel/50 p-3">
              <p className="text-[10px] tracking-[0.18em] uppercase text-ops-dim mb-2">
                // RECOMMENDED ACTIONS
              </p>
              <ol className="space-y-1">
                {incident.recommended_actions.map((action, i) => (
                  <li key={i} className="text-[11px] text-ops-amber flex gap-2">
                    <span className="text-ops-dim font-mono flex-shrink-0 tabular-nums">
                      {String(i + 1).padStart(2, "0")}.
                    </span>
                    {action}
                  </li>
                ))}
              </ol>
            </div>
          )}

          {/* IP enrichment inline */}
          {(incident.ip_country || incident.abuse_confidence_score != null) && (
            <div className="flex flex-wrap gap-5 text-[10px] font-mono text-ops-dim">
              {incident.ip_country && (
                <span>GEO: <span className="text-ops-amber">{incident.ip_country}</span></span>
              )}
              {incident.abuse_confidence_score != null && (
                <span>
                  ABUSEIPDB:{" "}
                  <span
                    className={clsx(
                      incident.abuse_confidence_score > 80
                        ? "text-ops-threat font-bold"
                        : incident.abuse_confidence_score > 40
                        ? "text-orange-400"
                        : "text-ops-amber",
                    )}
                  >
                    {incident.abuse_confidence_score}%
                  </span>
                </span>
              )}
            </div>
          )}

          {/* Markdown report */}
          <div className="report-content">
            <ReactMarkdown remarkPlugins={[remarkGfm]}>
              {incident.report_markdown}
            </ReactMarkdown>
          </div>

          {/* Full report link */}
          <div className="pt-2 border-t border-ops-border flex justify-end">
            <Link
              href={`/incidents/${incident.id}`}
              className="text-[10px] tracking-[0.18em] uppercase text-ops-dim hover:text-ops-amber transition-colors"
            >
              FULL REPORT →
            </Link>
          </div>

        </div>
      )}
    </div>
  );
}
