import { useState } from "react";
import { ChevronDown, ShieldAlert, ShieldCheck, ShieldQuestion } from "lucide-react";
import type { TriageResultItem } from "@/engine/types";
import {
  Field,
  GLOSSARY,
  Pill,
  StateField,
  confidenceTone,
  priorityTone,
} from "./primitives";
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
  const detailId = `detail-${item.cveId}-${item.rank}`;

  return (
    <article className="panel overflow-hidden">
      <div className="flex flex-col gap-4 p-5 sm:flex-row">
        <div className="flex shrink-0 items-start gap-3">
          <div className="flex size-11 items-center justify-center rounded-md bg-secondary font-display text-lg text-secondary-foreground">
            #{item.rank}
          </div>
        </div>

        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <Pill tone={priorityTone(item.priorityDisplay)} title={GLOSSARY.priority}>
              {item.priorityDisplay === "Needs verification"
                ? "Needs verification"
                : `${item.priorityDisplay.toUpperCase()} priority`}
            </Pill>
            <Pill tone={confidenceTone(item.confidence)} title={GLOSSARY.confidence}>
              Confidence {item.confidence.toLowerCase()}
            </Pill>
            {item.evidence.kev === true ? (
              <Pill tone="critical" title={GLOSSARY.kev}>
                Known exploited
              </Pill>
            ) : null}
          </div>

          {/* 1. WHAT — plain-language headline is the loudest element. */}
          <h3 className="mt-2 flex items-start gap-2 font-display text-base leading-snug text-foreground sm:text-lg">
            <Icon className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden />
            <span>{item.headline}</span>
          </h3>
          <p className="mt-1 font-mono text-xs text-muted-foreground">
            {item.cveId} · {item.productName}
          </p>

          {/* 2. WHY — the three strongest reasons, always visible. */}
          <ul className="mt-3 space-y-1 text-sm text-foreground">
            {item.why.slice(0, 3).map((line) => (
              <li key={line} className="flex gap-2">
                <span className="mt-1.5 size-1.5 shrink-0 rounded-full bg-primary" aria-hidden />
                <span>{line}</span>
              </li>
            ))}
          </ul>

          {/* 3. ACTION — one clear next step. */}
          <p className="mt-3 rounded-md bg-surface-muted px-3 py-2 text-sm text-foreground">
            <span className="data-label mr-2">Do next</span>
            {item.nextAction[0]}
          </p>

          {/* 4. EVIDENCE — compact, plain language, original values on hover. */}
          <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
            <Field
              label="Priority score"
              value={`${item.score.toFixed(1)} / 100`}
              title={GLOSSARY.priority}
            />
            <Field label="CVSS" value={item.evidence.plain.cvss} title={GLOSSARY.cvss} />
            <Field label="Known exploited" value={item.evidence.plain.kev.replace("Known exploited: ", "")} title={GLOSSARY.kev} />
            <Field label="EPSS" value={item.evidence.plain.epss} title={GLOSSARY.epss} />
          </div>

          <button
            type="button"
            onClick={() => setOpen((v) => !v)}
            className="mt-4 inline-flex items-center gap-1.5 rounded-md border border-input bg-surface px-3 py-1.5 text-sm font-medium text-foreground transition-colors hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring"
            aria-expanded={open}
            aria-controls={detailId}
          >
            {open ? "Hide technical detail" : "View technical detail"}
            <ChevronDown className={cn("size-4 transition-transform", open && "rotate-180")} aria-hidden />
          </button>
        </div>
      </div>

      {open ? (
        <div id={detailId} className="border-t border-border bg-surface-muted/60 p-5">
          <div className="grid gap-6 lg:grid-cols-2">
            <div>
              <h4 className="data-label">Full reasoning for priority #{item.rank}</h4>
              <ul className="mt-2 space-y-1.5 text-sm text-foreground">
                {item.why.map((line) => (
                  <li key={line} className="flex gap-2">
                    <span className="mt-1.5 size-1.5 shrink-0 rounded-full bg-primary" aria-hidden />
                    <span>{line}</span>
                  </li>
                ))}
              </ul>

              <h4 className="data-label mt-5">Score breakdown (actual algorithm output)</h4>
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

              {item.rankGap ? (
                <>
                  <h4 className="data-label mt-5">
                    Why this ranks below #1 ({item.rankGap.leaderCveId})
                  </h4>
                  <ul className="mt-2 space-y-1 text-sm text-foreground">
                    {item.rankGap.sentences.map((sentence) => (
                      <li key={sentence} className="flex gap-2">
                        <span
                          className="mt-1.5 size-1.5 shrink-0 rounded-full bg-muted-foreground"
                          aria-hidden
                        />
                        <span>{sentence}</span>
                      </li>
                    ))}
                  </ul>
                  <table className="mt-2 w-full text-xs">
                    <caption className="sr-only">
                      Component-by-component comparison with the top-ranked item
                    </caption>
                    <thead>
                      <tr className="border-b border-border text-left">
                        <th className="py-1 pr-2 data-label font-medium">Component</th>
                        <th className="py-1 data-label w-16 text-right font-medium">This</th>
                        <th className="py-1 data-label w-16 text-right font-medium">#1</th>
                        <th className="py-1 data-label w-16 text-right font-medium">Diff</th>
                      </tr>
                    </thead>
                    <tbody>
                      {item.rankGap.lines.map((line) => (
                        <tr key={line.component} className="border-b border-border/70 last:border-0">
                          <td className="py-1 pr-2 text-foreground">{line.component}</td>
                          <td className="py-1 text-right font-mono tabular-nums text-muted-foreground">
                            {line.candidate.toFixed(1)}
                          </td>
                          <td className="py-1 text-right font-mono tabular-nums text-muted-foreground">
                            {line.leader.toFixed(1)}
                          </td>
                          <td
                            className={cn(
                              "py-1 text-right font-mono tabular-nums",
                              line.delta < 0 ? "text-critical" : "text-foreground",
                            )}
                          >
                            {line.delta > 0 ? "+" : ""}
                            {line.delta.toFixed(1)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </>
              ) : (
                <p className="mt-5 rounded-md bg-surface px-3 py-2 text-sm text-muted-foreground">
                  This is the highest-scoring item for this organisation, so there is no higher-ranked
                  item to compare it against.
                </p>
              )}

              <h4 className="data-label mt-5">Confidence reasoning</h4>
              <ul className="mt-2 space-y-1 text-sm text-muted-foreground">
                {item.confidenceReasons.map((reason) => (
                  <li key={reason}>• {reason}</li>
                ))}
              </ul>
            </div>

            <div>
              <h4 className="data-label">Potential impact (evidence-bounded)</h4>
              <p className="mt-2 text-sm text-foreground">{item.impact}</p>

              <div className="mt-5 grid gap-4 sm:grid-cols-3">
                <KnowledgeList title="What we know" items={item.whatWeKnow} />
                <KnowledgeList title="What we don't know" items={item.whatWeDontKnow} />
                <KnowledgeList title="What to verify" items={item.whatToVerify} />
              </div>

              <h4 className="data-label mt-5">Safe next steps</h4>
              <ol className="mt-2 list-decimal space-y-1.5 pl-5 text-sm text-foreground">
                {item.nextAction.map((action) => (
                  <li key={action}>{action}</li>
                ))}
              </ol>

              <h4 className="data-label mt-5">Match &amp; version</h4>
              <div className="mt-2 grid grid-cols-2 gap-3">
                <Field
                  label="Organisation product"
                  value={item.matchedContext.matchedOrgProduct ?? "no match"}
                />
                <Field label="Dataset product" value={item.matchedContext.matchedCveProduct} />
                <Field
                  label="Match tier"
                  value={item.matchedContext.matchTier.replace(/_/g, " ").toLowerCase()}
                />
                <Field label="Match confidence" value={item.matchedContext.matchConfidence} />
                <Field
                  label="Vendor comparison"
                  value={item.matchedContext.vendorComparison.replace(/_/g, " ")}
                />
                <Field
                  label="Version status"
                  value={item.matchedContext.versionStatus.replace(/_/g, " ").toLowerCase()}
                />
                <StateField label="Installed version" field={item.matchedContext.installedVersion} />
                <StateField label="Exposure" field={item.matchedContext.exposure} />
                <StateField label="Importance" field={item.matchedContext.importance} />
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

              <h4 className="data-label mt-5">How the product was matched</h4>
              <ul className="mt-2 space-y-1 text-sm text-muted-foreground">
                {item.matchEvidence.map((line) => (
                  <li key={line}>• {line}</li>
                ))}
              </ul>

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

function KnowledgeList({ title, items }: { title: string; items: string[] }) {
  return (
    <div>
      <h5 className="data-label">{title}</h5>
      {items.length === 0 ? (
        <p className="mt-1 text-sm text-muted-foreground">—</p>
      ) : (
        <ul className="mt-1 space-y-1 text-sm text-foreground">
          {items.map((entry) => (
            <li key={entry}>• {entry}</li>
          ))}
        </ul>
      )}
    </div>
  );
}
