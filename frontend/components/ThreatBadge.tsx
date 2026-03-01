"use client";

import clsx from "clsx";

export type Severity = "Low" | "Medium" | "High" | "Critical";

interface ThreatBadgeProps {
  label: string;
  isAttack: boolean;
  severity?: Severity;
  size?: "sm" | "md" | "lg";
}

const ATTACK_TYPE_SEVERITY: Record<string, Severity> = {
  "DoS Hulk":                   "High",
  "DoS GoldenEye":              "High",
  "DoS slowloris":              "High",
  "DoS Slowhttptest":           "High",
  "DDoS":                       "Critical",
  "PortScan":                   "Medium",
  "FTP-Patator":                "High",
  "SSH-Patator":                "High",
  "Bot":                        "Critical",
  "Web Attack – Brute Force":   "High",
  "Web Attack – XSS":           "High",
  "Web Attack – Sql Injection": "Critical",
  "Infiltration":               "Critical",
  "Heartbleed":                 "Critical",
};

export function getSeverityFromLabel(label: string, isAttack: boolean): Severity {
  if (!isAttack) return "Low";
  return ATTACK_TYPE_SEVERITY[label] ?? "Medium";
}

const SIZE: Record<"sm" | "md" | "lg", string> = {
  sm: "text-[10px] px-1.5 py-px  tracking-[0.08em]",
  md: "text-[11px] px-2   py-0.5 tracking-[0.08em]",
  lg: "text-xs     px-2.5 py-1   tracking-[0.08em]",
};

const SEVERITY_STYLE: Record<Severity, string> = {
  Low:      "border-yellow-600/30 text-yellow-400  bg-yellow-900/10",
  Medium:   "border-orange-500/30 text-orange-400  bg-orange-900/10",
  High:     "border-red-500/30    text-red-400      bg-red-900/10",
  Critical: "border-ops-threat/50 text-ops-threat   bg-ops-threat-dim/30 text-glow-threat",
};

export default function ThreatBadge({
  label,
  isAttack,
  severity,
  size = "md",
}: ThreatBadgeProps) {
  const sev = severity ?? getSeverityFromLabel(label, isAttack);

  if (!isAttack) {
    return (
      <span
        className={clsx(
          "inline-flex items-center gap-1 font-mono uppercase font-medium border",
          "border-ops-safe/25 text-ops-safe bg-ops-safe-dim/20",
          SIZE[size],
        )}
      >
        <span className="text-[8px] leading-none">●</span>
        BENIGN
      </span>
    );
  }

  const isCritical = sev === "Critical";

  return (
    <span
      className={clsx(
        "inline-flex items-center gap-1 font-mono uppercase font-medium border",
        SEVERITY_STYLE[sev],
        SIZE[size],
      )}
    >
      <span className={clsx("text-[8px] leading-none", isCritical && "animate-blink")}>▲</span>
      {label.toUpperCase()}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  const STYLE: Record<Severity, string> = {
    Low:      "border-yellow-600/30 text-yellow-400  bg-yellow-900/10",
    Medium:   "border-orange-500/30 text-orange-400  bg-orange-900/10",
    High:     "border-red-500/30    text-red-400      bg-red-900/10",
    Critical: "border-ops-threat/50 text-ops-threat   bg-ops-threat-dim/30 text-glow-threat",
  };

  return (
    <span
      className={clsx(
        "inline-flex items-center gap-1 text-[10px] px-2 py-0.5 border font-bold uppercase tracking-[0.15em] font-mono",
        STYLE[severity],
      )}
    >
      {severity === "Critical" && (
        <span className="animate-blink text-[8px] leading-none">▲</span>
      )}
      {severity.toUpperCase()}
    </span>
  );
}
