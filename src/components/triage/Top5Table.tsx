import type { TriageResultItem } from "@/engine/types";
import { Pill, confidenceTone, priorityTone } from "./primitives";

/** Presentation-only short label for the first recommended action. */
function actionLabel(action: string): string {
  const text = action.toLowerCase();
  if (text.includes("patch") || text.includes("update")) return "Patch";
  if (text.includes("verify") || text.includes("confirm") || text.includes("check")) return "Verify";
  if (text.includes("isolate") || text.includes("restrict")) return "Restrict";
  return "Review";
}

/** Compact at-a-glance ranking, shown above the cards on wider screens. */
export function Top5Table({
  items,
  onOpen,
}: {
  items: TriageResultItem[];
  onOpen: (item: TriageResultItem) => void;
}) {
  if (items.length === 0) return null;
  return (
    <div className="panel hidden overflow-hidden md:block">
      <table className="w-full text-sm">
        <caption className="sr-only">Top priorities at a glance</caption>
        <thead>
          <tr className="border-b border-border text-left">
            <th className="data-label w-10 px-4 py-2 font-medium">#</th>
            <th className="data-label px-3 py-2 font-medium">CVE</th>
            <th className="data-label px-3 py-2 font-medium">Priority</th>
            <th className="data-label px-3 py-2 font-medium">Confidence</th>
            <th className="data-label px-3 py-2 font-medium">Product</th>
            <th className="data-label px-3 py-2 font-medium">Action</th>
            <th className="px-3 py-2">
              <span className="sr-only">Details</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {items.map((item) => (
            <tr key={`${item.cveId}-${item.productName}`} className="border-b border-border/70 last:border-0">
              <td className="px-4 py-2 font-medium tabular-nums text-muted-foreground">{item.rank}</td>
              <td className="px-3 py-2 font-mono text-xs text-foreground">{item.cveId}</td>
              <td className="px-3 py-2">
                <span className="flex items-center gap-2">
                  <span className="font-medium tabular-nums text-foreground">
                    {item.score.toFixed(1)}
                  </span>
                  <Pill tone={priorityTone(item.priorityDisplay)}>{item.priorityDisplay}</Pill>
                </span>
              </td>
              <td className="px-3 py-2">
                <Pill tone={confidenceTone(item.confidence)}>{item.confidence}</Pill>
              </td>
              <td className="max-w-[14rem] truncate px-3 py-2 text-foreground">{item.productName}</td>
              <td className="px-3 py-2 text-foreground" title={item.nextAction[0]}>
                {actionLabel(item.nextAction[0] ?? "")}
              </td>
              <td className="px-3 py-2 text-right">
                <button
                  type="button"
                  onClick={() => onOpen(item)}
                  className="rounded-md px-2 py-1 text-sm font-medium text-primary underline-offset-4 hover:underline focus-visible:ring-2 focus-visible:ring-ring"
                >
                  Details<span className="sr-only"> for {item.cveId}</span>
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
