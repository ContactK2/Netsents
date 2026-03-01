"use client";

import { useEffect, useState } from "react";
import IncidentCard, { Incident } from "@/components/IncidentCard";
import clsx from "clsx";

const API_URL = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
const PAGE_SIZE = 20;

const SEVERITIES = ["All", "Critical", "High", "Medium", "Low"] as const;
type SeverityFilter = typeof SEVERITIES[number];

const ACTIVE_STYLE: Record<SeverityFilter, string> = {
  All:      "bg-ops-amber/10 text-ops-amber",
  Critical: "bg-ops-threat/10 text-ops-threat text-glow-threat",
  High:     "bg-red-900/10 text-red-400",
  Medium:   "bg-orange-900/10 text-orange-400",
  Low:      "bg-yellow-900/10 text-yellow-400",
};

export default function IncidentsPage() {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [hasMore, setHasMore] = useState(true);
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("All");

  const fetchIncidents = async (p: number, sev: SeverityFilter) => {
    setLoading(true);
    try {
      const params = new URLSearchParams({ page: String(p), page_size: String(PAGE_SIZE) });
      if (sev !== "All") params.set("severity", sev);
      const res = await fetch(`${API_URL}/incidents?${params}`);
      if (!res.ok) throw new Error("failed");
      const data: Incident[] = await res.json();
      setIncidents((prev) => (p === 1 ? data : [...prev, ...data]));
      setHasMore(data.length === PAGE_SIZE);
    } catch {
      setHasMore(false);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    setPage(1);
    fetchIncidents(1, severityFilter);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [severityFilter]);

  const loadMore = () => {
    const next = page + 1;
    setPage(next);
    fetchIncidents(next, severityFilter);
  };

  return (
    <div className="space-y-5">

      {/* ── Header ── */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 pb-4 border-b border-ops-border">
        <div>
          <p className="text-[10px] tracking-[0.28em] uppercase text-ops-dim mb-1">
            SYSTEM // INCIDENT MANAGEMENT
          </p>
          <h1 className="text-xl font-bold tracking-[0.12em] uppercase text-glow leading-none">
            INCIDENT LOG
          </h1>
          <p className="text-[11px] text-ops-dim mt-1 tracking-wide">
            // AGENT-GENERATED THREAT INTELLIGENCE REPORTS
          </p>
        </div>

        {/* Severity filter */}
        <div className="flex border border-ops-border">
          {SEVERITIES.map((s) => (
            <button
              key={s}
              onClick={() => setSeverityFilter(s)}
              className={clsx(
                "text-[10px] px-3 py-1.5 uppercase tracking-[0.15em] border-r border-ops-border last:border-r-0 transition-colors",
                severityFilter === s
                  ? ACTIVE_STYLE[s]
                  : "text-ops-dim hover:text-ops-amber",
              )}
            >
              {s}
            </button>
          ))}
        </div>
      </div>

      {/* ── Incident list ── */}
      <div className="space-y-2">
        {loading && incidents.length === 0 ? (
          <div className="flex justify-center items-center py-20 text-ops-dim">
            <div className="flex items-center gap-3 text-[11px] tracking-[0.2em] uppercase">
              <div className="w-3 h-3 border border-ops-amber border-t-transparent animate-spin" />
              LOADING INCIDENT DATA...
            </div>
          </div>
        ) : incidents.length === 0 ? (
          <div className="panel-border py-20 flex flex-col items-center text-ops-dim">
            <p className="text-[11px] tracking-[0.22em] uppercase">// NO INCIDENTS FOUND</p>
            <p className="text-[10px] mt-2 tracking-wide">
              {severityFilter !== "All"
                ? `NO ${severityFilter.toUpperCase()} INCIDENTS ON RECORD`
                : "ALL CLEAR — NO THREATS DETECTED"}
            </p>
          </div>
        ) : (
          incidents.map((inc) => <IncidentCard key={inc.id} incident={inc} />)
        )}
      </div>

      {/* ── Load more ── */}
      {hasMore && !loading && (
        <div className="flex justify-center pt-2">
          <button
            onClick={loadMore}
            className="text-[10px] tracking-[0.18em] uppercase text-ops-dim hover:text-ops-amber px-6 py-2 border border-ops-border hover:border-ops-border-bright transition-colors"
          >
            [ LOAD MORE ]
          </button>
        </div>
      )}
      {loading && incidents.length > 0 && (
        <div className="flex justify-center pt-2">
          <div className="w-3 h-3 border border-ops-amber border-t-transparent animate-spin" />
        </div>
      )}

    </div>
  );
}
