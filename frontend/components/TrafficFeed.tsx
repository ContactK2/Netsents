"use client";

import { useEffect, useRef, useState } from "react";
import { formatDistanceToNow } from "date-fns";
import clsx from "clsx";
import ThreatBadge from "./ThreatBadge";

const API_URL = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
const MAX_EVENTS = 200;

export interface TrafficEvent {
  id?: number;
  timestamp?: string;
  src_ip?: string;
  dst_ip?: string;
  src_port?: number;
  dst_port?: number;
  protocol?: string;
  prediction: string;
  is_attack: boolean;
  confidence: number;
  anomaly_score?: number;
  is_anomaly?: boolean;
  type?: string;
  incident_id?: number;
  severity?: string;
  attack_type?: string;
}

interface TrafficFeedProps {
  onStats?: (stats: { total: number; attacks: number; anomalies: number }) => void;
}

const FILTERS = ["ALL", "ATTACKS", "BENIGN"] as const;
type Filter = typeof FILTERS[number];

const TABLE_HEADERS = ["TIME", "SOURCE", "DST:PORT", "PROTO", "CLASSIFICATION", "CONF%"] as const;

export default function TrafficFeed({ onStats }: TrafficFeedProps) {
  const [events, setEvents] = useState<TrafficEvent[]>([]);
  const [connected, setConnected] = useState(false);
  const [filter, setFilter] = useState<Filter>("ALL");
  const statsRef = useRef({ total: 0, attacks: 0, anomalies: 0 });

  useEffect(() => {
    const es = new EventSource(`${API_URL}/stream`);
    es.onopen  = () => setConnected(true);
    es.onerror = () => setConnected(false);

    es.onmessage = (e) => {
      try {
        const data: TrafficEvent = JSON.parse(e.data);
        if (!data.prediction) return;

        setEvents((prev) => [data, ...prev].slice(0, MAX_EVENTS));

        statsRef.current.total++;
        if (data.is_attack)  statsRef.current.attacks++;
        if (data.is_anomaly) statsRef.current.anomalies++;
        onStats?.({ ...statsRef.current });
      } catch {
        // ignore parse errors / ping frames
      }
    };

    return () => es.close();
  }, [onStats]);

  const filtered = events.filter((e) => {
    if (filter === "ATTACKS") return e.is_attack || e.is_anomaly;
    if (filter === "BENIGN")  return !e.is_attack && !e.is_anomaly;
    return true;
  });

  return (
    <div className="flex flex-col h-full">

      {/* ── Controls bar ── */}
      <div className="px-4 py-2 border-b border-ops-border flex items-center justify-between flex-shrink-0">
        <div className="flex items-center gap-2">
          <div
            className={clsx(
              "w-1.5 h-1.5 rounded-full",
              connected ? "bg-ops-safe animate-pulse" : "bg-ops-threat animate-pulse",
            )}
          />
          <span className="text-[10px] tracking-[0.18em] uppercase text-ops-dim">
            {connected ? "STREAM:CONNECTED" : "RECONNECTING..."}
          </span>
        </div>

        {/* Filter tabs */}
        <div className="flex border border-ops-border">
          {FILTERS.map((f) => (
            <button
              key={f}
              onClick={() => setFilter(f)}
              className={clsx(
                "text-[10px] px-3 py-1 tracking-[0.15em] uppercase transition-colors border-r border-ops-border last:border-r-0",
                filter === f
                  ? "bg-ops-amber/10 text-ops-amber"
                  : "text-ops-dim hover:text-ops-amber",
              )}
            >
              {f}
            </button>
          ))}
        </div>
      </div>

      {/* ── Table ── */}
      <div className="flex-1 overflow-y-auto">
        <table className="w-full text-xs border-collapse">
          <thead className="sticky top-0 z-10 bg-ops-panel">
            <tr className="border-b border-ops-border">
              {TABLE_HEADERS.map((h, i) => (
                <th
                  key={h}
                  className={clsx(
                    "py-2 text-[10px] font-medium tracking-[0.14em] text-ops-dim uppercase whitespace-nowrap",
                    i === 0 ? "pl-4 pr-3 text-left" : "px-3 text-left",
                    i === TABLE_HEADERS.length - 1 && "text-right pr-4",
                  )}
                >
                  {h}
                </th>
              ))}
            </tr>
          </thead>

          <tbody>
            {filtered.length === 0 && (
              <tr>
                <td
                  colSpan={TABLE_HEADERS.length}
                  className="text-center text-ops-dim py-16 text-[11px] tracking-[0.2em] uppercase"
                >
                  {connected ? "// AWAITING TRAFFIC DATA..." : "// CONNECTING TO STREAM..."}
                </td>
              </tr>
            )}

            {filtered.map((event, idx) => (
              <tr
                key={`${event.id ?? ""}-${idx}`}
                className={clsx(
                  "border-b border-ops-border/40 animate-slide-in",
                  event.is_attack ? "threat-row" : "benign-row",
                )}
              >
                {/* Time */}
                <td className="pl-4 pr-3 py-1.5 text-ops-dim whitespace-nowrap font-mono text-[10px]">
                  {event.timestamp
                    ? formatDistanceToNow(new Date(event.timestamp), { addSuffix: true })
                    : "just now"}
                </td>

                {/* Source IP */}
                <td className="px-3 py-1.5 font-mono text-[11px]">
                  <span className={event.is_attack ? "text-ops-threat text-glow-threat" : "text-ops-amber"}>
                    {event.src_ip ?? "—"}
                  </span>
                  {event.src_port != null && (
                    <span className="text-ops-dim">:{event.src_port}</span>
                  )}
                </td>

                {/* Dst port */}
                <td className="px-3 py-1.5 font-mono text-ops-dim text-[11px]">
                  {event.dst_port ?? "—"}
                </td>

                {/* Protocol */}
                <td className="px-3 py-1.5 text-ops-dim text-[10px] tracking-[0.12em] uppercase">
                  {event.protocol ?? "—"}
                </td>

                {/* Classification */}
                <td className="px-3 py-1.5">
                  <ThreatBadge label={event.prediction} isAttack={event.is_attack} size="sm" />
                  {event.is_anomaly && !event.is_attack && (
                    <span className="ml-2 text-[10px] text-yellow-500 tracking-widest">ANOMALY</span>
                  )}
                </td>

                {/* Confidence */}
                <td className="pr-4 pl-3 py-1.5 text-right font-mono text-[11px]">
                  <span className={event.confidence > 0.8 ? "text-ops-amber" : "text-ops-dim"}>
                    {event.confidence > 0 ? `${(event.confidence * 100).toFixed(1)}` : "—"}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

    </div>
  );
}
