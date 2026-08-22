import type { ReactNode } from "react";
import type { DataAvailability, FieldState } from "@/engine/types";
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
  title,
}: {
  tone?: Tone;
  children: ReactNode;
  className?: string;
  title?: string;
}) {
  return (
    <span className={cn(toneClass[tone], className)} title={title}>
      {children}
    </span>
  );
}

export function priorityTone(priority: string): Tone {
  switch (priority) {
    case "Critical":
      return "critical";
    case "High":
      return "high";
    case "Medium":
      return "moderate";
    case "Needs verification":
      return "low";
    default:
      return "low";
  }
}

export function confidenceTone(confidence: string): Tone {
  if (confidence === "HIGH") return "moderate";
  if (confidence === "MEDIUM") return "high";
  return "low";
}

export function availabilityTone(status: DataAvailability): Tone {
  if (status === "AVAILABLE") return "moderate";
  if (status === "INFERRED") return "high";
  return "low";
}

export function availabilityLabel(status: DataAvailability): string {
  switch (status) {
    case "AVAILABLE":
      return "Available";
    case "INFERRED":
      return "Inferred";
    case "NOT_SUPPLIED":
      return "Not supplied";
    case "NEEDS_VERIFICATION":
      return "Needs verification";
    default:
      return "Unknown";
  }
}

/** Glossary text used consistently everywhere a signal name appears. */
export const GLOSSARY = {
  cvss: "CVSS: the vendor-published technical severity of the flaw, from 0 to 10.",
  kev:
    "Known exploited (CISA KEV): the supplied dataset flags this vulnerability as observed being exploited in the wild.",
  epss:
    "EPSS: the published probability that this vulnerability will see exploitation activity in the near term.",
  confidence:
    "Confidence answers 'how certain are we that this applies to you?'. It is separate from priority.",
  priority:
    "Priority answers 'how urgent is this for this organisation?'. It combines your weighted CVSS/KEV/EPSS evidence with supplied context, minus an uncertainty adjustment.",
} as const;

export function Stat({
  label,
  value,
  hint,
  title,
}: {
  label: string;
  value: ReactNode;
  hint?: string;
  title?: string;
}) {
  return (
    <div className="panel px-4 py-3" title={title}>
      <p className="data-label">{label}</p>
      <p className="mt-1 font-display text-2xl leading-none text-foreground">{value}</p>
      {hint ? <p className="mt-1 text-xs text-muted-foreground">{hint}</p> : null}
    </div>
  );
}

export function Field({
  label,
  value,
  title,
}: {
  label: string;
  value: ReactNode;
  title?: string;
}) {
  return (
    <div className="min-w-0">
      <p className="data-label" title={title}>
        {label}
      </p>
      <p
        className="mt-0.5 truncate text-sm text-foreground"
        title={title ?? (typeof value === "string" ? value : undefined)}
      >
        {value}
      </p>
    </div>
  );
}

/** Renders a contextual field honestly: value plus its availability state. */
export function StateField({ label, field }: { label: string; field: FieldState<string> }) {
  const hasUsableValue =
    field.value !== null && (field.status === "AVAILABLE" || field.status === "INFERRED");
  const provenance = `${field.source}${field.reason ? ` — ${field.reason}` : ""}`;
  return (
    <div className="min-w-0">
      <p className="data-label">{label}</p>
      <p className="mt-0.5 flex flex-wrap items-center gap-1.5 text-sm text-foreground">
        {hasUsableValue ? <span title={provenance}>{field.value}</span> : null}
        <Pill tone={availabilityTone(field.status)} title={provenance}>
          {availabilityLabel(field.status)}
        </Pill>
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
