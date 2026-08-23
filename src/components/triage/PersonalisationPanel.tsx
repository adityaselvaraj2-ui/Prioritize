import type { PersonalisationReport } from "@/engine/personalisation";
import type { ValidationReport } from "@/engine/validation";
import { Pill, SectionTitle } from "./primitives";

/**
 * Proof that the ranking is personalised: the same dataset run through every
 * supplied organisation, with the reason each difference occurs.
 */
export function PersonalisationPanel({ report }: { report: PersonalisationReport }) {
  return (
    <section className="space-y-5">
      <SectionTitle hint="The identical dataset is ranked for every supplied organisation. Differences are attributed to profile weights, product scope and risk appetite — never to randomness.">
        Personalisation proof
      </SectionTitle>

      <p className="panel p-4 text-sm text-foreground">{report.verdict}</p>

      <div className="panel overflow-x-auto">
        <table className="w-full min-w-[54rem] text-sm">
          <caption className="sr-only">
            Per-organisation ranking inputs and resulting Top 5 order
          </caption>
          <thead>
            <tr className="border-b border-border text-left">
              <Th>Organisation</Th>
              <Th>Weights (CVSS / KEV / EPSS)</Th>
              <Th>Risk appetite</Th>
              <Th>In scope</Th>
              <Th>Top 5 order</Th>
            </tr>
          </thead>
          <tbody>
            {report.rows.map((row) => (
              <tr key={row.orgId} className="border-b border-border/70 align-top last:border-0">
                <td className="px-3 py-2 font-medium text-foreground">{row.name}</td>
                <td className="px-3 py-2 font-mono text-xs tabular-nums text-muted-foreground">
                  {(row.weights.cvss * 100).toFixed(0)}% / {(row.weights.kev * 100).toFixed(0)}% /{" "}
                  {(row.weights.epss * 100).toFixed(0)}%
                  {row.weightsSupplied ? "" : " (fallback)"}
                </td>
                <td className="px-3 py-2 text-muted-foreground">
                  {row.riskAppetite ?? "not supplied"}
                </td>
                <td className="px-3 py-2 font-mono tabular-nums text-muted-foreground">
                  {row.inScope}
                </td>
                <td className="px-3 py-2">
                  <ol className="space-y-0.5 font-mono text-xs text-foreground">
                    {row.topCves.map((cve, index) => (
                      <li key={cve}>
                        {index + 1}. {cve}{" "}
                        <span className="text-muted-foreground">
                          ({row.topScores[index]?.toFixed(1)})
                        </span>
                      </li>
                    ))}
                  </ol>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        {report.pairs.map((pair) => (
          <div key={`${pair.a}-${pair.b}`} className="panel p-4">
            <div className="flex flex-wrap items-center gap-2">
              <h4 className="font-display text-sm text-foreground">
                {pair.a} vs {pair.b}
              </h4>
              <Pill tone={pair.identicalOrder ? "moderate" : "low"}>
                {pair.identicalOrder ? "identical order" : "different order"}
              </Pill>
            </div>
            <p className="mt-1 text-xs text-muted-foreground">
              Shared Top-5 CVEs: {pair.sharedTopCves.length ? pair.sharedTopCves.join(", ") : "none"}
            </p>
            <ul className="mt-2 space-y-1 text-sm text-foreground">
              {pair.reasons.map((reason) => (
                <li key={reason} className="flex gap-2">
                  <span className="mt-1.5 size-1.5 shrink-0 rounded-full bg-primary" aria-hidden />
                  <span>{reason}</span>
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>
    </section>
  );
}

/** Structured data-contract report: what was rejected, repaired or ignored. */
export function DataQualityPanel({
  dataset,
  profiles,
}: {
  dataset: ValidationReport;
  profiles: ValidationReport;
}) {
  const groups = [
    { title: "Vulnerability dataset", report: dataset },
    { title: "Organisation profiles", report: profiles },
  ];

  return (
    <section className="space-y-5">
      <SectionTitle hint="Every input is treated as untrusted. A malformed value is either rejected with a reason or conservatively treated as not supplied — it is never guessed, and it can never corrupt the ranking.">
        Data quality report
      </SectionTitle>
      {groups.map(({ title, report }) => (
        <div key={title} className="panel p-4">
          <div className="flex flex-wrap items-center gap-2">
            <h4 className="font-display text-sm text-foreground">{title}</h4>
            <Pill tone={report.errorCount ? "critical" : "low"}>
              {report.errorCount} rejected
            </Pill>
            <Pill tone={report.warningCount ? "moderate" : "neutral"}>
              {report.warningCount} repaired
            </Pill>
            <Pill tone="neutral">{report.infoCount} noted</Pill>
          </div>
          {report.issues.length === 0 ? (
            <p className="mt-2 text-sm text-muted-foreground">
              No contract violations detected — every row matched the expected schema.
            </p>
          ) : (
            <ul className="mt-3 space-y-2 text-sm">
              {report.issues.slice(0, 40).map((item, index) => (
                <li key={`${item.code}-${index}`} className="flex flex-wrap items-start gap-2">
                  <Pill
                    tone={
                      item.severity === "ERROR"
                        ? "critical"
                        : item.severity === "WARNING"
                          ? "moderate"
                          : "neutral"
                    }
                  >
                    {item.code.replace(/_/g, " ").toLowerCase()}
                  </Pill>
                  <span className="min-w-0 flex-1 text-foreground">
                    {item.message}
                    {item.record ? (
                      <span className="ml-1 font-mono text-xs text-muted-foreground">
                        [{item.record}
                        {item.field ? ` · ${item.field}` : ""}]
                      </span>
                    ) : null}
                  </span>
                </li>
              ))}
            </ul>
          )}
          {report.issues.length > 40 ? (
            <p className="mt-2 text-xs text-muted-foreground">
              Showing the first 40 of {report.issues.length} entries.
            </p>
          ) : null}
        </div>
      ))}
    </section>
  );
}

function Th({ children }: { children: React.ReactNode }) {
  return <th className="px-3 py-2 data-label font-medium">{children}</th>;
}
