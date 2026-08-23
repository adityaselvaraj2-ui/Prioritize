import { Check, Upload, X } from "lucide-react";
import type { GoldSetReport } from "@/engine/evaluation";
import type { DatasetSummary } from "@/engine/loader";
import { Pill, SectionTitle, Stat } from "./primitives";

export function ValidationPanel({
  gold,
  negative,
  generalisation,
  datasetSummary,
  datasetErrors,
  profileErrors,
}: {
  gold: GoldSetReport;
  negative: {
    passed: boolean;
    cveId: string | null;
    product: string | null;
    cvss: number | null;
    reason: string | null;
    organisation: string;
  };
  generalisation: { passed: boolean; detail: string; pending?: boolean };
  datasetSummary: DatasetSummary;
  datasetErrors: string[];
  profileErrors: string[];
}) {
  return (
    <div className="space-y-8">
      <section>
        <SectionTitle hint={gold.note}>Gold-set sanity check</SectionTitle>
        <div className="space-y-4">
          {gold.evaluations.map((evaluation) => (
            <div key={evaluation.goldColumn} className="panel p-5">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="font-display text-base text-foreground">{evaluation.profileName}</h3>
                <Pill>{evaluation.orgId}</Pill>
                <Pill>{evaluation.goldColumn}</Pill>
                <Pill tone="moderate" title="How this gold column was mapped to a profile.">
                  mapping: {evaluation.mappingMethod.replace(/_/g, " ")}
                </Pill>
                {evaluation.exactOrder ? <Pill tone="moderate">Exact order match</Pill> : null}
              </div>

              <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
                <Stat label="Top-1 agreement" value={evaluation.top1Agreement ? "Yes" : "No"} />
                <Stat
                  label="Top-3 overlap"
                  value={`${evaluation.top3Overlap.hits}/${evaluation.top3Overlap.of}`}
                />
                <Stat
                  label="Top-5 overlap"
                  value={`${evaluation.top5Overlap.hits}/${evaluation.top5Overlap.of}`}
                />
                <Stat
                  label="Mean 1/rank"
                  value={evaluation.meanReciprocalRank}
                  hint="mean reciprocal rank of gold items"
                />
                <Stat
                  label="Spearman ρ"
                  value={evaluation.spearman ?? "n/a"}
                  hint={`Pairwise agreement ${evaluation.pairwiseAgreement.agreed}/${evaluation.pairwiseAgreement.total}`}
                />
              </div>

              <div className="mt-4 overflow-x-auto">
                <table className="w-full min-w-[38rem] text-sm">
                  <thead className="bg-surface-muted text-left">
                    <tr className="[&>th]:px-3 [&>th]:py-2 [&>th]:text-[0.6875rem] [&>th]:uppercase [&>th]:tracking-wider [&>th]:text-muted-foreground">
                      <th>CVE</th>
                      <th>Product</th>
                      <th>Practitioner rank</th>
                      <th>System rank</th>
                      <th className="text-right">Score</th>
                      <th>In organisation scope</th>
                    </tr>
                  </thead>
                  <tbody>
                    {evaluation.rows.map((row) => (
                      <tr key={row.cveId} className="border-t border-border [&>td]:px-3 [&>td]:py-2">
                        <td className="font-mono text-xs">{row.cveId}</td>
                        <td>{row.product}</td>
                        <td>{row.goldRank}</td>
                        <td>{row.systemRank ?? "not ranked"}</td>
                        <td className="text-right font-mono tabular-nums">{row.score.toFixed(1)}</td>
                        <td>{row.inScope ? "Yes (profile product)" : "No (out-of-scope tail)"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="mt-3 text-xs text-muted-foreground">
                Practitioner order: {evaluation.goldRanking.join(" → ")} · System order:{" "}
                {evaluation.systemRanking.join(" → ")}
              </p>
            </div>
          ))}
          {gold.unmappedColumns.length ? (
            <p className="panel px-4 py-3 text-sm text-foreground">
              Gold-set organisation mapping unavailable for: {gold.unmappedColumns.join(", ")}. No
              guess is made — these columns are reported, not scored.
            </p>
          ) : null}
        </div>
      </section>

      <section className="grid gap-4 lg:grid-cols-2">
        <TestResult
          passed={negative.passed}
          title="Negative test: high CVSS, irrelevant product"
          body={
            negative.cveId
              ? `${negative.cveId} (${negative.product}) has CVSS ${negative.cvss} but was excluded from ${negative.organisation}'s Top 5. Reason: ${negative.reason}`
              : "No high-severity out-of-scope record was found in the supplied dataset for this organisation."
          }
        />
        <TestResult
          passed={generalisation.passed}
          pending={generalisation.pending ?? false}
          title="Profile D generalisation test"
          body={generalisation.detail}
        />
      </section>

      <section>
        <SectionTitle hint="Computed at load time from the supplied files. Nothing is modified.">
          Data validation summary
        </SectionTitle>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Stat
            label="Rows parsed"
            value={datasetSummary.rowCount}
            hint={`${datasetSummary.recordCount} valid records`}
          />
          <Stat label="Malformed rows" value={datasetSummary.malformedRows} />
          <Stat
            label="Duplicate CVE + product"
            value={datasetSummary.duplicateCveProduct}
            hint={`${datasetSummary.duplicateCveIds} CVE IDs appear for multiple products`}
          />
          <Stat
            label="Known-exploited flags"
            value={`${datasetSummary.kevTrue} yes / ${datasetSummary.kevFalse} no`}
            hint={`${datasetSummary.kevUnknown} not supplied`}
          />
          <Stat
            label="CVSS range"
            value={`${datasetSummary.cvssRange[0] ?? "—"} – ${datasetSummary.cvssRange[1] ?? "—"}`}
          />
          <Stat
            label="EPSS range"
            value={`${datasetSummary.epssRange[0] ?? "—"} – ${datasetSummary.epssRange[1] ?? "—"}`}
          />
          <Stat label="Unique products" value={datasetSummary.uniqueProducts.length} />
          <Stat
            label="Missing cells"
            value={Object.values(datasetSummary.missingValues).reduce((a, b) => a + b, 0)}
            hint={datasetSummary.columns.join(", ")}
          />
        </div>
        <div className="panel mt-4 p-5">
          <h4 className="data-label">Products present in the dataset</h4>
          <p className="mt-2 text-sm text-foreground">{datasetSummary.uniqueProducts.join(" · ")}</p>
          <h4 className="data-label mt-4">Loader messages</h4>
          {datasetErrors.length === 0 && profileErrors.length === 0 ? (
            <p className="mt-2 text-sm text-muted-foreground">
              No validation errors: all rows and all organisation profiles loaded cleanly.
            </p>
          ) : (
            <ul className="mt-2 space-y-1 text-sm text-critical">
              {[...datasetErrors, ...profileErrors].map((message) => (
                <li key={message}>• {message}</li>
              ))}
            </ul>
          )}
        </div>
      </section>
    </div>
  );
}

function TestResult({
  passed,
  pending = false,
  title,
  body,
}: {
  passed: boolean;
  pending?: boolean;
  title: string;
  body: string;
}) {
  const tone = pending ? "low" : passed ? "moderate" : "critical";
  const label = pending ? "Awaiting profile" : passed ? "Passed" : "Failed";
  return (
    <div className="panel p-5">
      <div className="flex items-center gap-2">
        <span
          className={
            pending
              ? "flex size-6 items-center justify-center rounded-full bg-secondary text-muted-foreground"
              : passed
                ? "flex size-6 items-center justify-center rounded-full bg-moderate-soft text-moderate"
                : "flex size-6 items-center justify-center rounded-full bg-critical-soft text-critical"
          }
        >
          {pending ? (
            <Upload className="size-3.5" aria-hidden />
          ) : passed ? (
            <Check className="size-4" aria-hidden />
          ) : (
            <X className="size-4" aria-hidden />
          )}
        </span>
        <h3 className="font-display text-base text-foreground">{title}</h3>
        <Pill tone={tone}>{label}</Pill>
      </div>
      <p className="mt-2 text-sm text-muted-foreground">{body}</p>
    </div>
  );
}
