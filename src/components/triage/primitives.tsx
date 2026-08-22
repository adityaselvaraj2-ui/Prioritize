import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

const toneClass = {
  critical: "pill pill-critical",
  high: "pill pill-high",
  moderate: "pill pill-moderate",
  low: "pill pill-low",
  neutral: "pill",
} as const;

export type Tone = keyof typeof toneClass;

export function Pill({
  tone = "neutral",
  children,
  className,
}: {
  tone?: Tone;
  children: ReactNode;
  className?: string;
}) {
  return <span className={cn(toneClass[tone], className)}>{children}</span>;
}

export function priorityTone(priority: string): Tone {
  switch (priority) {
    case "Critical":
      return "critical";
    case "High":
      return "high";
    case "Moderate":
      return "moderate";
    default:
      return "low";
  }
}

export function confidenceTone(confidence: string): Tone {
  if (confidence === "HIGH") return "moderate";
  if (confidence === "MEDIUM") return "high";
  return "low";
}

export function Stat({
  label,
  value,
  hint,
}: {
  label: string;
  value: ReactNode;
  hint?: string;
}) {
  return (
    <div className="panel px-4 py-3">
      <p className="data-label">{label}</p>
      <p className="mt-1 font-display text-2xl leading-none text-foreground">{value}</p>
      {hint ? <p className="mt-1 text-xs text-muted-foreground">{hint}</p> : null}
    </div>
  );
}

export function Field({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="min-w-0">
      <p className="data-label">{label}</p>
      <p className="mt-0.5 truncate text-sm text-foreground" title={typeof value === "string" ? value : undefined}>
        {value}
      </p>
    </div>
  );
}

export function SectionTitle({ children, hint }: { children: ReactNode; hint?: string }) {
  return (
    <div className="mb-3">
      <h2 className="font-display text-lg text-foreground">{children}</h2>
      {hint ? <p className="mt-0.5 text-sm text-muted-foreground">{hint}</p> : null}
    </div>
  );
}
