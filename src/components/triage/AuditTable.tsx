import { useMemo, useState } from "react";
import type { Candidate } from "@/engine/types";
import { Pill } from "./primitives";

export function AuditTable({
  candidates,
  emptyMessage,
}: {
  candidates: Candidate[];
  emptyMessage: string;
}) {
  const [query, setQuery] = useState("");
  const [limit, setLimit] = useState(50);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return candidates;
    return candidates.filter(
      (c) => c.cveId.toLowerCase().includes(q) || c.productName.toLowerCase().includes(q),
    );
  }, [candidates, query]);

  if (candidates.length === 0) {
    return <p className="panel p-5 text-sm text-muted-foreground">{emptyMessage}</p>;
  }

  return (
    <div className="panel overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-4 py-3">
        <p className="text-sm text-muted-foreground">
          {filtered.length} of {candidates.length} records
        </p>
        <input
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="Filter by CVE or product"
          className="w-56 rounded-md border border-input bg-surface px-3 py-1.5 text-sm outline-none focus:ring-2 focus:ring-ring"
        />
      </div>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[62rem] text-sm">
          <thead className="bg-surface-muted text-left">
            <tr className="[&>th]:px-3 [&>th]:py-2 [&>th]:text-[0.6875rem] [&>th]:font-semibold [&>th]:uppercase [&>th]:tracking-wider [&>th]:text-muted-foreground">
              <th>CVE</th>
              <th>Product</th>
              <th>Match tier</th>
              <th>Version</th>
              <th>Confidence</th>
              <th className="text-right">CVSS</th>
              <th>KEV</th>
              <th className="text-right">EPSS</th>
              <th className="text-right">Context</th>
              <th className="text-right">Penalty</th>
              <th className="text-right">Score</th>
              <th>Relevance / exclusion reason</th>
            </tr>
          </thead>
          <tbody>
            {filtered.slice(0, limit).map((candidate) => (
              <tr
                key={`${candidate.cveId}-${candidate.productName}`}
                className="border-t border-border [&>td]:px-3 [&>td]:py-2"
              >
                <td className="font-mono text-xs">{candidate.cveId}</td>
                <td>{candidate.productName}</td>
                <td className="text-xs text-muted-foreground">
                  {candidate.matchTier.replace(/_/g, " ").toLowerCase()}
                  <span className="block">{candidate.matchMethod}</span>
                </td>
                <td className="text-xs text-muted-foreground">
                  {candidate.versionStatus.replace(/_/g, " ")}
                </td>
                <td>
                  <Pill tone={candidate.confidenceLabel === "LOW" ? "low" : "moderate"}>
                    {candidate.confidenceLabel}
                  </Pill>
                </td>
                <td className="text-right font-mono tabular-nums">{candidate.record.cvss ?? "—"}</td>
                <td>{candidate.record.kev === null ? "—" : candidate.record.kev ? "Yes" : "No"}</td>
                <td className="text-right font-mono tabular-nums">{candidate.record.epss ?? "—"}</td>
                <td className="text-right font-mono tabular-nums">
                  {(candidate.breakdown.exposureModifier + candidate.breakdown.importanceModifier).toFixed(1)}
                </td>
                <td className="text-right font-mono tabular-nums text-critical">
                  −{candidate.breakdown.uncertaintyPenalty.toFixed(1)}
                </td>
                <td className="text-right font-mono font-semibold tabular-nums">{candidate.score.toFixed(1)}</td>
                <td className="text-xs text-muted-foreground">
                  {candidate.excludedReason ?? candidate.relevance.replace(/_/g, " ")}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {filtered.length > limit ? (
        <div className="border-t border-border p-3 text-center">
          <button
            type="button"
            onClick={() => setLimit((v) => v + 100)}
            className="rounded-md border border-input px-3 py-1.5 text-sm font-medium hover:bg-accent"
          >
            Show more ({filtered.length - limit} remaining)
          </button>
        </div>
      ) : null}
    </div>
  );
}
