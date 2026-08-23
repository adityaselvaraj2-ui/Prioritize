import type { TriageResultItem } from "@/engine/types";
import { Pill, confidenceTone, priorityTone } from "./primitives";

/**
 * Presentation-only: pick the most decision-relevant existing reason for the
 * compact card (never rewritten, never invented) and keep it to one sentence.
 */
function shortWhy(why: string[]): string {
  const preferred = why.find((line) => !/match tier|normalis/i.test(line)) ?? why[0] ?? "";
  const firstSentence = preferred.split(/(?<=\.)\s/)[0] ?? preferred;
  return firstSentence;
}

/**
 * LEVEL 1 — decision information only.
 * Rank, CVE, title, priority, score, confidence, product, one reason,
 * one action, and a way into the details drawer. Nothing else.
 */
export function PriorityRow({
  item,
  onOpen,
}: {
  item: TriageResultItem;
  onOpen: (item: TriageResultItem) => void;
}) {
  const priorityText =
    item.priorityDisplay === "Needs verification"
      ? "Needs verification"
      : `${item.priorityDisplay} priority`;

  return (
    <article className="panel p-4 sm:p-5">
      <div className="flex gap-4">
        <p
          className="shrink-0 font-display text-2xl leading-none tabular-nums text-muted-foreground"
          aria-label={`Rank ${item.rank}`}
        >
          #{item.rank}
        </p>

        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-xs text-muted-foreground">{item.cveId}</span>
            <Pill tone={priorityTone(item.priorityDisplay)}>{priorityText}</Pill>
            {item.evidence.kev === true ? <Pill tone="critical">Exploited</Pill> : null}
          </div>

          <h3 className="mt-1.5 text-sm font-semibold leading-snug text-foreground sm:text-base">
            {item.headline}
          </h3>

          <dl className="mt-2 flex flex-wrap gap-x-5 gap-y-1 text-sm">
            <div className="flex gap-1.5">
              <dt className="text-muted-foreground">Priority</dt>
              <dd className="font-medium tabular-nums text-foreground">{item.score.toFixed(1)}</dd>
            </div>
            <div className="flex items-center gap-1.5">
              <dt className="text-muted-foreground">Confidence</dt>
              <dd>
                <Pill tone={confidenceTone(item.confidence)}>{item.confidence}</Pill>
              </dd>
            </div>
            <div className="flex min-w-0 gap-1.5">
              <dt className="text-muted-foreground">Affected</dt>
              <dd className="truncate font-medium text-foreground">{item.productName}</dd>
            </div>
          </dl>

          <p className="mt-2.5 text-sm text-foreground">
            <span className="data-label mr-2 align-middle">Why</span>
            <span className="line-clamp-2">{shortWhy(item.why)}</span>
          </p>
          <p className="mt-1 text-sm text-foreground">
            <span className="data-label mr-2">Do next</span>
            {item.nextAction[0]}
          </p>

          <button
            type="button"
            onClick={() => onOpen(item)}
            className="mt-3 rounded-md border border-input px-3 py-1.5 text-sm font-medium text-foreground transition-colors hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring"
          >
            View details
            <span className="sr-only"> for {item.cveId}</span>
          </button>
        </div>
      </div>
    </article>
  );
}
