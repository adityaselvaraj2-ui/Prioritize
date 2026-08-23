import type { ReactNode } from "react";
import { ChevronDown } from "lucide-react";
import type { TriageResultItem } from "@/engine/types";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Field, GLOSSARY, Pill, StateField, confidenceTone, priorityTone } from "./primitives";
import { cn } from "@/lib/utils";

/** Presentation-only wording for a score component's strength. */
function contribution(value: number): { label: string; tone: "critical" | "high" | "moderate" | "low" } {
  const magnitude = Math.abs(value);
  if (magnitude === 0) return { label: "No contribution", tone: "low" };
  if (magnitude >= 25) return { label: value < 0 ? "Large reduction" : "Strong", tone: "critical" };
  if (magnitude >= 10) return { label: value < 0 ? "Reduction" : "High", tone: "high" };
  return { label: value < 0 ? "Small reduction" : "Moderate", tone: "moderate" };
}

function Block({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="border-t border-border pt-4">
      <h3 className="data-label">{title}</h3>
      <div className="mt-2">{children}</div>
    </section>
  );
}

function Advanced({ title, children }: { title: string; children: ReactNode }) {
  return (
    <details className="group border-t border-border py-3">
      <summary className="flex cursor-pointer items-center justify-between gap-2 rounded-md text-sm font-medium text-foreground focus-visible:ring-2 focus-visible:ring-ring">
        {title}
        <ChevronDown
          className="size-4 shrink-0 text-muted-foreground transition-transform group-open:rotate-180"
          aria-hidden
        />
      </summary>
      <div className="mt-3">{children}</div>
    </details>
  );
}

function Bullets({ items, muted = false }: { items: string[]; muted?: boolean }) {
  if (items.length === 0) return <p className="text-sm text-muted-foreground">Not available.</p>;
  return (
    <ul className={cn("space-y-1 text-sm", muted ? "text-muted-foreground" : "text-foreground")}>
      {items.map((entry) => (
        <li key={entry} className="flex gap-2">
          <span className="mt-1.5 size-1.5 shrink-0 rounded-full bg-primary/70" aria-hidden />
          <span>{entry}</span>
        </li>
      ))}
    </ul>
  );
}

export function DetailSheet({
  item,
  onClose,
}: {
  item: TriageResultItem | null;
  onClose: () => void;
}) {
  return (
    <Sheet open={item !== null} onOpenChange={(open) => (open ? null : onClose())}>
      <SheetContent
        side="right"
        className="w-full overflow-y-auto sm:max-w-xl"
        aria-label="Vulnerability details"
      >
        {item ? <DetailBody item={item} /> : null}
      </SheetContent>
    </Sheet>
  );
}

function DetailBody({ item }: { item: TriageResultItem }) {
  const ctx = item.matchedContext;
  const uncertainty = item.scoreBreakdown.lines.find((l) => /uncertain/i.test(l.label));

  return (
    <>
      <SheetHeader className="pr-8 text-left">
        <p className="font-mono text-xs text-muted-foreground">
          #{item.rank} · {item.cveId}
        </p>
        <SheetTitle className="text-base leading-snug sm:text-lg">{item.headline}</SheetTitle>
        <SheetDescription className="sr-only">
          Detailed explanation, evidence and recommended action for {item.cveId}.
        </SheetDescription>
      </SheetHeader>

      {/* A. Overview */}
      <div className="mt-4 flex flex-wrap items-center gap-2">
        <Pill tone={priorityTone(item.priorityDisplay)}>
          {item.priorityDisplay === "Needs verification"
            ? "Needs verification"
            : `${item.priorityDisplay} priority`}
        </Pill>
        <Pill tone={confidenceTone(item.confidence)}>Confidence {item.confidence}</Pill>
        {item.evidence.kev === true ? <Pill tone="critical">Known exploited</Pill> : null}
      </div>
      <dl className="mt-3 grid grid-cols-2 gap-3">
        <Field label="Priority score" value={`${item.score.toFixed(1)} / 100`} title={GLOSSARY.priority} />
        <Field label="Affected product" value={item.productName} />
      </dl>

      <div className="mt-5 space-y-4">
        {/* B. Why this is prioritised */}
        <Block title={`Why #${item.rank}?`}>
          <Bullets items={item.why.slice(0, 4)} />
        </Block>

        {/* C. Organisation impact */}
        <Block title="Organisation impact">
          <p className="text-sm text-foreground">{item.impact}</p>
          <dl className="mt-3 grid grid-cols-2 gap-3">
            <StateField label="Exposure" field={ctx.exposure} />
            <StateField label="Importance" field={ctx.importance} />
          </dl>
        </Block>

        {/* F. Recommended action */}
        <Block title="Recommended action">
          <p className="text-sm font-medium text-foreground">{item.nextAction[0]}</p>
          {item.nextAction.length > 1 ? (
            <ol className="mt-2 list-decimal space-y-1 pl-5 text-sm text-muted-foreground">
              {item.nextAction.slice(1).map((action) => (
                <li key={action}>{action}</li>
              ))}
            </ol>
          ) : null}
        </Block>

        {/* Collapsed by default from here down. */}
        <div>
          <Advanced title="Risk signals">
            <dl className="grid grid-cols-2 gap-3">
              <Field label="CVSS" value={item.evidence.plain.cvss} title={GLOSSARY.cvss} />
              <Field label="EPSS" value={item.evidence.plain.epss} title={GLOSSARY.epss} />
              <Field
                label="Known exploited"
                value={item.evidence.plain.kev.replace("Known exploited: ", "")}
                title={GLOSSARY.kev}
              />
              <Field label="Version status" value={ctx.versionStatus.replace(/_/g, " ").toLowerCase()} />
            </dl>
          </Advanced>

          <Advanced title="Confidence & uncertainty">
            <p className="text-sm text-foreground">
              Confidence {item.confidence}
              {uncertainty ? ` · uncertainty adjustment ${uncertainty.value.toFixed(1)}` : ""}
            </p>
            <div className="mt-3 grid gap-3 sm:grid-cols-3">
              <KnowledgeList title="Known" items={item.whatWeKnow} />
              <KnowledgeList title="Not supplied" items={item.whatWeDontKnow} />
              <KnowledgeList title="To verify" items={item.whatToVerify} />
            </div>
            {item.confidenceReasons.length ? (
              <div className="mt-3">
                <Bullets items={item.confidenceReasons} muted />
              </div>
            ) : null}
            {item.caveats.length ? (
              <div className="mt-3">
                <h4 className="data-label">Caveats</h4>
                <div className="mt-1">
                  <Bullets items={item.caveats} muted />
                </div>
              </div>
            ) : null}
          </Advanced>

          <Advanced title="Score breakdown">
            <table className="w-full text-sm">
              <caption className="sr-only">Score components for {item.cveId}</caption>
              <tbody>
                {item.scoreBreakdown.lines.map((line) => {
                  const c = contribution(line.value);
                  return (
                    <tr key={line.label} className="border-b border-border/70 last:border-0">
                      <td className="py-1.5 pr-2 text-foreground">{line.label}</td>
                      <td className="py-1.5 pr-2">
                        <Pill tone={c.tone}>{c.label}</Pill>
                      </td>
                      <td className="w-16 py-1.5 text-right font-mono tabular-nums text-muted-foreground">
                        {line.value > 0 ? "+" : ""}
                        {line.value.toFixed(1)}
                      </td>
                    </tr>
                  );
                })}
                <tr>
                  <td className="pt-2 font-medium text-foreground" colSpan={2}>
                    Total priority score
                  </td>
                  <td className="pt-2 text-right font-mono font-semibold tabular-nums text-foreground">
                    {item.score.toFixed(1)}
                  </td>
                </tr>
              </tbody>
            </table>
          </Advanced>

          {item.rankGap ? (
            <Advanced title={`Why not #1 (${item.rankGap.leaderCveId})?`}>
              <Bullets items={item.rankGap.sentences} muted />
              <table className="mt-3 w-full text-xs">
                <caption className="sr-only">Component comparison with the top-ranked item</caption>
                <thead>
                  <tr className="border-b border-border text-left">
                    <th className="data-label py-1 pr-2 font-medium">Component</th>
                    <th className="data-label w-14 py-1 text-right font-medium">This</th>
                    <th className="data-label w-14 py-1 text-right font-medium">#1</th>
                    <th className="data-label w-14 py-1 text-right font-medium">Diff</th>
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
            </Advanced>
          ) : null}

          <Advanced title="Technical evidence">
            <dl className="grid grid-cols-2 gap-3">
              <Field label="Organisation product" value={ctx.matchedOrgProduct ?? "Not available"} />
              <Field label="Dataset product" value={ctx.matchedCveProduct} />
              <Field label="Match tier" value={ctx.matchTier.replace(/_/g, " ").toLowerCase()} />
              <Field label="Match confidence" value={ctx.matchConfidence} />
              <Field label="Vendor comparison" value={ctx.vendorComparison.replace(/_/g, " ")} />
              <StateField label="Installed version" field={ctx.installedVersion} />
            </dl>
            <div className="mt-3">
              <h4 className="data-label">How the product was matched</h4>
              <div className="mt-1">
                <Bullets items={item.matchEvidence} muted />
              </div>
            </div>
          </Advanced>

          <Advanced title="Raw data & provenance">
            <dl className="space-y-1.5 text-xs">
              {item.sources.map((source) => (
                <div key={source.label}>
                  <dt className="font-semibold text-foreground">{source.label}</dt>
                  <dd className="break-words font-mono text-muted-foreground">{source.value}</dd>
                </div>
              ))}
            </dl>
          </Advanced>
        </div>
      </div>
    </>
  );
}

function KnowledgeList({ title, items }: { title: string; items: string[] }) {
  return (
    <div>
      <h4 className="data-label">{title}</h4>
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
