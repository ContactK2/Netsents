"use client";

import { useCallback, useEffect, useState } from "react";
import TrafficFeed from "@/components/TrafficFeed";
import IncidentCard, { Incident } from "@/components/IncidentCard";
import clsx from "clsx";

const API_URL = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

interface Stats {
  total_flows: number;
  total_attacks: number;
  total_incidents: number;
  critical_incidents: number;
}

interface LiveStats {
  total: number;
  attacks: number;
  anomalies: number;
}

/* ── Threat-rate bar ──────────────────────────────────────────────── */
function ThreatMeter({ ratio }: { ratio: number }) {
  const BARS = 24;
  const filled = Math.round(ratio * BARS);
  const level =
    ratio > 0.65 ? "CRITICAL" : ratio > 0.4 ? "HIGH" : ratio > 0.15 ? "MEDIUM" : "LOW";
  const levelColor =
    ratio > 0.65
      ? "text-ops-threat text-glow-threat"
      : ratio > 0.4
      ? "text-orange-400"
      : ratio > 0.15
      ? "text-yellow-400"
      : "text-ops-safe text-glow-safe";

  return (
    <div className="flex items-center gap-3">
      <span className="text-[10px] tracking-[0.18em] uppercase text-ops-dim">THREAT RATE</span>
      <div className="flex gap-px items-center">
        {Array.from({ length: BARS }).map((_, i) => {
          const pct = i / BARS;
          const active = i < filled;
          const barColor = active
            ? pct > 0.65 ? "bg-ops-threat" : pct > 0.4 ? "bg-orange-500" : "bg-yellow-500"
            : "bg-ops-border";
          return <div key={i} className={clsx("w-[3px] h-3.5", barColor)} />;
        })}
      </div>
      <span className={clsx("text-[11px] font-bold tracking-[0.15em] min-w-[4.5rem]", levelColor)}>
        {level}
      </span>
    </div>
  );
}

/* ── Stat card ────────────────────────────────────────────────────── */
function StatCard({
  label,
  value,
  accent,
  sub,
}: {
  label: string;
  value: number | string;
  accent?: string;
  sub?: string;
}) {
  return (
    <div className="panel-border panel-corners p-4 relative overflow-hidden">
      <div className="absolute inset-0 bg-gradient-to-br from-[rgba(245,166,35,0.025)] to-transparent pointer-events-none" />
      <p className="text-[10px] tracking-[0.22em] uppercase text-ops-dim mb-2">[ {label} ]</p>
      <p className={clsx("text-3xl font-bold tabular-nums leading-none", accent ?? "text-ops-amber text-glow")}>
        {typeof value === "number" ? value.toLocaleString() : value}
      </p>
      {sub && (
        <p className="text-[10px] text-ops-dim mt-2 tracking-wide">{sub}</p>
      )}
    </div>
  );
}

/* ── Dashboard page ───────────────────────────────────────────────── */
export default function DashboardPage() {
  const [dbStats, setDbStats] = useState<Stats | null>(null);
  const [liveStats, setLiveStats] = useState<LiveStats>({ total: 0, attacks: 0, anomalies: 0 });
  const [recentIncidents, setRecentIncidents] = useState<Incident[]>([]);

  useEffect(() => {
    const fetchStats = async () => {
      try {
        const [statsRes, incidentsRes] = await Promise.all([
          fetch(`${API_URL}/stats`),
          fetch(`${API_URL}/incidents?page=1&page_size=5`),
        ]);
        if (statsRes.ok) setDbStats(await statsRes.json());
        if (incidentsRes.ok) setRecentIncidents(await incidentsRes.json());
      } catch {
        // backend not yet available
      }
    };
    fetchStats();
    const interval = setInterval(fetchStats, 10_000);
    return () => clearInterval(interval);
  }, []);

  const handleLiveStats = useCallback((stats: LiveStats) => {
    setLiveStats(stats);
  }, []);

  const attackRatio =
    dbStats && dbStats.total_flows > 0
      ? dbStats.total_attacks / dbStats.total_flows
      : 0;

  return (
    <div className="space-y-5">

      {/* ── Header ── */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 pb-4 border-b border-ops-border">
        <div>
          <p className="text-[10px] tracking-[0.28em] uppercase text-ops-dim mb-1">
            SYSTEM // NETWORK INTRUSION DETECTION
          </p>
          <h1 className="text-xl font-bold tracking-[0.12em] uppercase text-glow leading-none">
            OPERATIONS MONITOR
          </h1>
        </div>
        <ThreatMeter ratio={attackRatio} />
      </div>

      {/* ── Stat cards ── */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <StatCard
          label="TOTAL FLOWS"
          value={dbStats?.total_flows ?? "—"}
        />
        <StatCard
          label="THREATS DETECTED"
          value={dbStats?.total_attacks ?? "—"}
          accent="text-ops-threat text-glow-threat"
          sub={
            dbStats && dbStats.total_flows > 0
              ? `${(attackRatio * 100).toFixed(1)}% OF TRAFFIC`
              : undefined
          }
        />
        <StatCard
          label="TOTAL INCIDENTS"
          value={dbStats?.total_incidents ?? "—"}
          accent="text-orange-400"
        />
        <StatCard
          label="CRITICAL"
          value={dbStats?.critical_incidents ?? "—"}
          accent="text-ops-threat text-glow-threat"
        />
      </div>

      {/* ── Main grid ── */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">

        {/* Traffic feed — 2/3 */}
        <div className="xl:col-span-2 panel-border panel-corners flex flex-col h-[540px]">
          <div className="px-4 py-2.5 border-b border-ops-border flex items-center justify-between flex-shrink-0">
            <div className="flex items-center gap-2.5">
              <span className="w-1.5 h-1.5 rounded-full bg-ops-safe animate-pulse" />
              <span className="text-[10px] tracking-[0.22em] uppercase text-ops-dim">
                [ LIVE TRAFFIC FEED ]
              </span>
            </div>
            <span className="text-[10px] text-ops-dim tracking-wide font-mono">
              EVENTS: {liveStats.total.toLocaleString()}
            </span>
          </div>
          <div className="flex-1 overflow-hidden">
            <TrafficFeed onStats={handleLiveStats} />
          </div>
        </div>

        {/* Recent incidents — 1/3 */}
        <div className="xl:col-span-1 panel-border panel-corners flex flex-col h-[540px]">
          <div className="px-4 py-2.5 border-b border-ops-border flex items-center justify-between flex-shrink-0">
            <span className="text-[10px] tracking-[0.22em] uppercase text-ops-dim">
              [ RECENT INCIDENTS ]
            </span>
            <a
              href="/incidents"
              className="text-[10px] tracking-[0.18em] uppercase text-ops-dim hover:text-ops-amber transition-colors"
            >
              VIEW ALL →
            </a>
          </div>
          <div className="flex-1 overflow-y-auto p-3 space-y-2">
            {recentIncidents.length === 0 ? (
              <div className="flex flex-col items-center justify-center h-full text-ops-dim">
                <p className="text-xs tracking-[0.2em] uppercase">// NO INCIDENTS</p>
                <p className="text-[10px] mt-1 tracking-wide">ALL CLEAR</p>
              </div>
            ) : (
              recentIncidents.map((inc) => (
                <IncidentCard key={inc.id} incident={inc} />
              ))
            )}
          </div>
        </div>

      </div>
    </div>
  );
}
