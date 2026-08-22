import { useState } from "react";
import { ChevronDown, ShieldAlert, ShieldCheck, ShieldQuestion } from "lucide-react";
import type { TriageResultItem } from "@/engine/types";
import { Field, Pill, confidenceTone, priorityTone } from "./primitives";
import { cn } from "@/lib/utils";

function relevanceIcon(item: TriageResultItem) {
  if (item.relevance === "CONFIRMED_MATCH") return ShieldCheck;
  if (item.relevance === "LIKELY_MATCH") return ShieldAlert;
  return ShieldQuestion;
}

export function FindingCard({
  item,
  defaultOpen = false,
}: {
  item: TriageResultItem;
  defaultOpen?: boolean;
}) {
  const [open, setOpen] = useState(defaultOpen);
  const Icon = relevanceIcon(item);

  return (
    <article className="panel overflow-hidden">
      <div className="flex flex-col gap-4 p-5 sm:flex-row">
        <div className="flex shrink-0 items-start gap-3">
          <div className="flex size-11 items-center justify-center rounded-md bg-secondary font-display text-lg text-secondary-foreground">
            {item.rank}
          </div>
        </div>

        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <Pill tone={priorityTone(item.priority)}>{item.priority} priority</Pill>
            <Pill tone={confidenceTone(item.confidence)}>Confidence {item.confidence}</Pill>
            <Pill>{item.relevance.replace(/_/g, " ")}</Pill>
            {item.evidence.kev === true ? <Pill tone="critical">CISA KEV</Pill> : null}
          </div>

          <h3 className="mt-2 flex items-start gap-2 font-display text-base leading-snug text-foreground sm:text-lg">
            <Icon className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden />
            <span>{item.headline}</span>
          </h3>
          <p className="mt-1 font-mono text-xs text-muted-foreground">
            {item.cveId} · {item.productName}
          </p>

          <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
            <Field label="Priority score" value={`${item.score} / 100`} />
            <Field label="CVSS" value={item.evidence.cvss ?? "not supplied"} />
            <Field label="KEV" value={item.evidence.kev === null ? "not supplied" : item.evidence.kev ? "Yes" : "No"} />
            <Field label="EPSS" value={item.evidence.epss ?? "not supplied"} />
            <Field label="Exposure" value={item.matchedContext.exposure} />
            <Field label="Importance" value={item.matchedContext.importance} />
          </div>

          <button
            type="button"
            onClick={() => setOpen((v) => !v)}
            className="mt-4 inline-flex items-center gap-1.5 rounded-md border border-input bg-surface px-3 py-1.5 text-sm font-medium text-foreground transition-colors hover:bg-accent"
            aria-expanded={open}
          >
            {open ? "Hide detail" : "Why this rank, impact & next step"}
            <ChevronDown className={cn("size-4 transition-transform", open && "rotate-180")} aria-hidden />
          </button>
        </div>
      </div>

      {open ? (
        <div className="border-t border-border bg-surface-muted/60 p-5">
          <div className="grid gap-6 lg:grid-cols-2">
            <div>
              <h4 className="data-label">Why this is priority #{item.rank}</h4>
              <ul className="mt-2 space-y-1.5 text-sm text-foreground">
                {item.why.map((line) => (
                  <li key={line} className="flex gap-2">
                    <span className="mt-1.5 size-1.5 shrink-0 rounded-full bg-primary" aria-hidden />
                    <span>{line}</span>
                  </li>
                ))}
              </ul>

              <h4 className="data-label mt-5">Score breakdown</h4>
              <table className="mt-2 w-full text-sm">
                <tbody>
                  {item.scoreBreakdown.lines.map((line) => (
                    <tr key={line.label} className="border-b border-border/70 last:border-0">
                      <td className="py-1.5 pr-2 align-top text-foreground">
                        {line.label}
                        <span className="block text-xs text-muted-foreground">{line.detail}</span>
                      </td>
                      <td
                        className={cn(
                          "w-20 py-1.5 text-right align-top font-mono tabular-nums",
                          line.value < 0 ? "text-critical" : "text-foreground",
                        )}
                      >
                        {line.value > 0 ? "+" : ""}
                        {line.value.toFixed(1)}
                      </td>
                    </tr>
                  ))}
                  <tr>
                    <td className="pt-2 font-medium text-foreground">Total priority score</td>
                    <td className="pt-2 text-right font-mono font-semibold tabular-nums text-foreground">
                      {item.score.toFixed(1)}
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>

            <div>
              <h4 className="data-label">Potential impact (evidence-bounded)</h4>
              <p className="mt-2 text-sm text-foreground">{item.impact}</p>

              <h4 className="data-label mt-5">Safe next steps</h4>
              <ol className="mt-2 list-decimal space-y-1.5 pl-5 text-sm text-foreground">
                {item.nextAction.map((action) => (
                  <li key={action}>{action}</li>
                ))}
              </ol>

              <h4 className="data-label mt-5">Match &amp; version</h4>
              <div className="mt-2 grid grid-cols-2 gap-3">
                <Field label="Organisation product" value={item.matchedContext.matchedOrgProduct ?? "no match"} />
                <Field label="Dataset product" value={item.matchedContext.matchedCveProduct} />
                <Field label="Match method" value={item.matchedContext.matchMethod} />
                <Field label="Match confidence" value={item.matchedContext.matchConfidence} />
                <Field label="Installed version" value={item.matchedContext.installedVersion ?? "not supplied"} />
                <Field label="Version status" value={item.matchedContext.versionStatus.replace(/_/g, " ")} />
              </div>

              {item.caveats.length ? (
                <>
                  <h4 className="data-label mt-5">Caveats</h4>
                  <ul className="mt-2 space-y-1 text-sm text-muted-foreground">
                    {item.caveats.map((caveat) => (
                      <li key={caveat}>• {caveat}</li>
                    ))}
                  </ul>
                </>
              ) : null}

              <h4 className="data-label mt-5">Source &amp; traceability</h4>
              <dl className="mt-2 space-y-1.5 text-xs">
                {item.sources.map((source) => (
                  <div key={source.label}>
                    <dt className="font-semibold text-foreground">{source.label}</dt>
                    <dd className="break-words font-mono text-muted-foreground">{source.value}</dd>
                  </div>
                ))}
              </dl>
            </div>
          </div>
        </div>
      ) : null}
    </article>
  );
}
