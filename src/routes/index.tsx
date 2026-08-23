import { createFileRoute } from "@tanstack/react-router";
import { useMemo, useRef, useState } from "react";
import { Upload, RotateCcw, ShieldCheck, ChevronDown } from "lucide-react";
import { getSuppliedData, parseProfileInput } from "@/engine/dataset";
import { triage } from "@/engine/triage";
import { evaluateGoldSet, runNegativeTest } from "@/engine/evaluation";
import type { OrganisationProfile, TriageResultItem } from "@/engine/types";
import { PriorityRow } from "@/components/triage/PriorityRow";
import { Top5Table } from "@/components/triage/Top5Table";
import { DetailSheet } from "@/components/triage/DetailSheet";
import { AuditTable } from "@/components/triage/AuditTable";
import { ValidationPanel } from "@/components/triage/ValidationPanel";
import { DataQualityPanel, PersonalisationPanel } from "@/components/triage/PersonalisationPanel";
import { evaluatePersonalisation } from "@/engine/personalisation";
import {
  Field,
  GLOSSARY,
  Pill,
  SectionTitle,
  StateField,
  availabilityLabel,
  availabilityTone,
} from "@/components/triage/primitives";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "Personalised Vulnerability Triage — what to fix first" },
      {
        name: "description",
        content:
          "Offline, deterministic decision support that ranks the five vulnerabilities each organisation should fix first, with plain-language reasons, honest uncertainty, score breakdowns and sources.",
      },
      { property: "og:title", content: "Personalised Vulnerability Triage — what to fix first" },
      {
        property: "og:description",
        content:
          "Organisation-aware vulnerability prioritisation: product matching tiers, version honesty, confidence, explainable scoring and gold-set sanity checks.",
      },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: TriagePage,
});

const TABS = [
  "Top 5",
  "Needs verification",
  "Excluded",
  "Scoring details",
  "Personalisation",
  "Validation",
  "Data quality",
  "Audit",
] as const;
type Tab = (typeof TABS)[number];

const FILTERS = ["All", "Critical", "High", "Needs verification"] as const;
type Filter = (typeof FILTERS)[number];

function SummaryStat({ label, value }: { label: string; value: number }) {
  return (
    <div className="flex items-baseline gap-1.5">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="font-display text-base tabular-nums text-foreground">{value}</dd>
    </div>
  );
}

function TriagePage() {
  const supplied = useMemo(() => getSuppliedData(), []);
  const [uploaded, setUploaded] = useState<OrganisationProfile[]>([]);
  const [uploadMessage, setUploadMessage] = useState<string | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string>(supplied.profiles[0]?.orgId ?? "");
  const [tab, setTab] = useState<Tab>("Top 5");
  const [filter, setFilter] = useState<Filter>("All");
  const [detail, setDetail] = useState<TriageResultItem | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);

  const allProfiles = useMemo(
    () => [...supplied.profiles, ...uploaded],
    [supplied.profiles, uploaded],
  );
  const profile = allProfiles.find((p) => p.orgId === selectedId) ?? allProfiles[0];

  const result = useMemo(
    () => (profile ? triage(profile, supplied.dataset.records) : null),
    [profile, supplied.dataset.records],
  );

  const filteredTop5 = useMemo(() => {
    const items = result?.top5 ?? [];
    if (filter === "All") return items;
    return items.filter((item) => item.priorityDisplay === filter);
  }, [result, filter]);

  const gold = useMemo(
    () => evaluateGoldSet(supplied.goldCsv, supplied.profiles, supplied.dataset.records),
    [supplied.goldCsv, supplied.profiles, supplied.dataset.records],
  );

  const personalisation = useMemo(
    () => evaluatePersonalisation(allProfiles, supplied.dataset.records),
    [allProfiles, supplied.dataset.records],
  );

  const negative = useMemo(() => {
    if (!profile) return null;
    return { ...runNegativeTest(profile, supplied.dataset.records), organisation: profile.name };
  }, [profile, supplied.dataset.records]);

  const generalisation = useMemo(() => {
    if (uploaded.length === 0) {
      return {
        passed: false,
        pending: true,
        detail:
          "Upload an unseen profile JSON (same schema) to run this check. The engine reads organisations from file data only — no code path references organisation names.",
      };
    }
    const checks = uploaded.map((p) => {
      const r = triage(p, supplied.dataset.records);
      return `${p.name}: ${r.summary.matched} in-scope candidates, Top ${r.top5.length} produced, weights ${
        p.weightsSupplied ? "read from file" : "defaulted (none supplied)"
      }.`;
    });
    return {
      passed: true,
      pending: false,
      detail: `Loaded without code changes. ${checks.join(" ")}`,
    };
  }, [uploaded, supplied.dataset.records]);

  async function handleUpload(file: File) {
    setUploadError(null);
    const text = await file.text();
    const parsed = parseProfileInput(text);
    if (parsed.parseError) {
      setUploadError(parsed.parseError);
      return;
    }
    if (parsed.profiles.length === 0) {
      setUploadError(parsed.errors[0] ?? "No valid organisation found in the uploaded file.");
      return;
    }
    const fresh = parsed.profiles.filter(
      (p) => !allProfiles.some((existing) => existing.orgId === p.orgId),
    );
    setUploaded((prev) => [...prev, ...fresh]);
    setSelectedId(fresh[0]?.orgId ?? parsed.profiles[0]!.orgId);
    setUploadMessage(
      `Loaded ${parsed.profiles.length} organisation(s) from ${file.name}${
        parsed.errors.length ? ` — ${parsed.errors.length} entry/entries rejected` : ""
      }.`,
    );
  }

  if (!profile || !result) {
    return (
      <main className="mx-auto max-w-3xl p-8">
        <h1 className="font-display text-2xl">Personalised Vulnerability Triage</h1>
        <p className="mt-2 text-muted-foreground">
          No valid organisation profile could be loaded from the supplied files.
        </p>
      </main>
    );
  }

  return (
    <div className="min-h-screen bg-background">
      <header className="border-b border-border bg-surface">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-5 py-4">
          <div className="flex items-center gap-3">
            <span className="flex size-9 items-center justify-center rounded-md bg-primary text-primary-foreground">
              <ShieldCheck className="size-5" aria-hidden />
            </span>
            <div>
              <h1 className="font-display text-lg leading-tight text-foreground">
                Personalised Vulnerability Triage
              </h1>
              <p className="text-xs text-muted-foreground">
                What should this organisation fix first? · offline · deterministic · defensive-only
              </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <label className="data-label" htmlFor="org-select">
              Organisation
            </label>
            <select
              id="org-select"
              value={profile.orgId}
              onChange={(event) => setSelectedId(event.target.value)}
              className="rounded-md border border-input bg-surface px-3 py-2 text-sm outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {allProfiles.map((p) => (
                <option key={p.orgId} value={p.orgId}>
                  {p.name} ({p.orgId})
                </option>
              ))}
            </select>
            <input
              ref={fileInput}
              type="file"
              accept="application/json,.json"
              className="hidden"
              aria-label="Upload an unseen organisation profile"
              onChange={(event) => {
                const file = event.target.files?.[0];
                if (file) void handleUpload(file);
                event.target.value = "";
              }}
            />
            <button
              type="button"
              onClick={() => fileInput.current?.click()}
              className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-2 text-sm font-medium text-primary-foreground transition-colors hover:bg-primary/90 focus-visible:ring-2 focus-visible:ring-ring"
            >
              <Upload className="size-4" aria-hidden />
              Load unseen profile
            </button>
            {uploaded.length ? (
              <button
                type="button"
                onClick={() => {
                  setUploaded([]);
                  setSelectedId(supplied.profiles[0]!.orgId);
                  setUploadMessage(null);
                  setUploadError(null);
                }}
                className="inline-flex items-center gap-1.5 rounded-md border border-input px-3 py-2 text-sm font-medium hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring"
              >
                <RotateCcw className="size-4" aria-hidden />
                Reset
              </button>
            ) : null}
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-5 py-6">
        {uploadError ? (
          <p role="alert" className="panel mb-5 border-critical px-4 py-3 text-sm text-critical">
            {uploadError}
          </p>
        ) : null}
        {uploadMessage ? (
          <p className="panel mb-5 px-4 py-3 text-sm text-foreground">{uploadMessage}</p>
        ) : null}

        <section className="panel p-4 sm:p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="font-display text-lg text-foreground">{profile.name}</h2>
              {profile.sector ? <Pill tone="moderate">{profile.sector}</Pill> : null}
              {profile.riskAppetite ? <Pill>Risk appetite: {profile.riskAppetite}</Pill> : null}
            </div>
            <dl className="flex flex-wrap gap-x-6 gap-y-1 text-sm">
              <SummaryStat label="Top priorities" value={result.top5.length} />
              <SummaryStat label="In scope" value={result.summary.matched} />
              <SummaryStat label="Needs verification" value={result.summary.needsVerification} />
              <SummaryStat label="Records" value={result.summary.totalVulnerabilities} />
            </dl>
          </div>

          <details className="group mt-3 border-t border-border pt-3">
            <summary className="flex cursor-pointer items-center gap-1.5 text-sm font-medium text-foreground focus-visible:ring-2 focus-visible:ring-ring">
              Organisation context &amp; data availability
              <ChevronDown
                className="size-4 text-muted-foreground transition-transform group-open:rotate-180"
                aria-hidden
              />
            </summary>

            <p className="mt-3 max-w-3xl text-sm text-muted-foreground">
              Weights — CVSS {(profile.weights.cvss * 100).toFixed(0)}%, known-exploited{" "}
              {(profile.weights.kev * 100).toFixed(0)}%, EPSS{" "}
              {(profile.weights.epss * 100).toFixed(0)}%
              {profile.weightsSupplied ? " (from profile file)" : " (documented default)"}.
            </p>

            <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              {profile.technologies.map((tech) => (
                <div key={tech.productNormalized} className="rounded-md bg-surface-muted p-3">
                  <p className="text-sm font-medium text-foreground">{tech.product}</p>
                  <div className="mt-2 grid gap-2 sm:grid-cols-2">
                    <StateField label="Exposure" field={tech.exposure} />
                    <StateField label="Importance" field={tech.importance} />
                    <StateField label="Version" field={tech.version} />
                    <Field label="Source field" value={tech.sourceField} />
                  </div>
                </div>
              ))}
            </div>

            <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
              {result.dataAvailability.map((row) => (
                <div key={row.field} className="rounded-md bg-surface-muted p-3">
                  <div className="flex items-center justify-between gap-2">
                    <p className="text-sm font-medium text-foreground">{row.field}</p>
                    <Pill tone={availabilityTone(row.status)}>{availabilityLabel(row.status)}</Pill>
                  </div>
                  <p className="mt-1 text-xs text-muted-foreground">{row.detail}</p>
                </div>
              ))}
            </div>

            {profile.validationNotes.length ? (
              <ul className="mt-3 space-y-1 text-xs text-muted-foreground">
                {profile.validationNotes.map((note) => (
                  <li key={note}>• {note}</li>
                ))}
              </ul>
            ) : null}
          </details>
        </section>


        <nav className="mt-6 flex flex-wrap gap-1 border-b border-border" aria-label="Views">
          {TABS.map((name) => (
            <button
              key={name}
              type="button"
              onClick={() => setTab(name)}
              aria-current={tab === name ? "page" : undefined}
              className={cn(
                "-mb-px border-b-2 px-3 py-2 text-sm font-medium transition-colors focus-visible:ring-2 focus-visible:ring-ring",
                tab === name
                  ? "border-primary text-primary"
                  : "border-transparent text-muted-foreground hover:text-foreground",
              )}
            >
              {name}
            </button>
          ))}
        </nav>

        <div className="mt-6">
          {tab === "Top 5" ? (
            <section className="space-y-4">
              <div className="flex flex-wrap items-end justify-between gap-3">
                <SectionTitle hint="Fix these first. Uncertain items are labelled, never hidden.">
                  Top {result.top5.length} priorities
                </SectionTitle>
                <div className="mb-3 flex flex-wrap gap-1" role="group" aria-label="Filter priorities">
                  {FILTERS.map((name) => (
                    <button
                      key={name}
                      type="button"
                      onClick={() => setFilter(name)}
                      aria-pressed={filter === name}
                      className={cn(
                        "rounded-md border px-2.5 py-1 text-xs font-medium transition-colors focus-visible:ring-2 focus-visible:ring-ring",
                        filter === name
                          ? "border-primary bg-primary text-primary-foreground"
                          : "border-input text-muted-foreground hover:bg-accent hover:text-foreground",
                      )}
                    >
                      {name}
                    </button>
                  ))}
                </div>
              </div>
              {result.summary.shortfallNote ? (
                <p className="panel px-4 py-3 text-sm text-muted-foreground">
                  {result.summary.shortfallNote}
                </p>
              ) : null}
              {result.top5.length === 0 ? (
                <p className="panel p-5 text-sm text-muted-foreground">
                  No vulnerability in the supplied dataset matches this organisation's products.
                </p>
              ) : filteredTop5.length === 0 ? (
                <p className="panel p-5 text-sm text-muted-foreground">
                  No vulnerabilities match the current filter.
                </p>
              ) : (
                <>
                  <Top5Table items={filteredTop5} onOpen={setDetail} />
                  <div className="space-y-3">
                    {filteredTop5.map((item) => (
                      <PriorityRow
                        key={`${item.cveId}-${item.productName}`}
                        item={item}
                        onOpen={setDetail}
                      />
                    ))}
                  </div>
                </>
              )}
            </section>
          ) : null}

          {tab === "Needs verification" ? (
            <section className="space-y-3">
              <SectionTitle hint="In-scope items whose applicability could not be confirmed from the supplied data.">
                Needs verification ({result.needsVerification.length})
              </SectionTitle>
              {result.needsVerification.length === 0 ? (
                <p className="panel p-5 text-sm text-muted-foreground">
                  No in-scope candidate is currently in a verification-only state for this
                  organisation.
                </p>
              ) : (
                result.needsVerification
                  .slice(0, 25)
                  .map((item) => (
                    <PriorityRow
                      key={`${item.cveId}-${item.productName}`}
                      item={item}
                      onOpen={setDetail}
                    />
                  ))
              )}
            </section>
          ) : null}


          {tab === "Excluded" ? (
            <section>
              <SectionTitle hint="Retained for audit with an explicit reason — including high-severity records the organisation does not run.">
                Excluded / not relevant ({result.excluded.length})
              </SectionTitle>
              {negative ? (
                <p className="panel mb-4 px-4 py-3 text-sm text-foreground">
                  <strong>Negative test:</strong>{" "}
                  {negative.cveId
                    ? `${negative.cveId} (${negative.product}) carries CVSS ${negative.cvss} but is excluded — ${negative.reason} This is why the system is not a CVSS sort.`
                    : "No out-of-scope high-severity record was found for this organisation."}
                </p>
              ) : null}
              <AuditTable
                candidates={result.excluded}
                emptyMessage="Every dataset product matches this profile."
              />
            </section>
          ) : null}

          {tab === "Scoring details" ? (
            <section className="space-y-4">
              <SectionTitle hint="Deterministic formula, applied identically to every organisation.">
                Scoring methodology
              </SectionTitle>
              <div className="panel space-y-3 p-5 text-sm text-foreground">
                <p className="font-mono text-xs">
                  score = (cvss/10 × w_cvss + kev × w_kev + epss × w_epss) × 100 +
                  exposure_modifier + importance_modifier − uncertainty_penalty
                </p>
                <p>
                  <strong>Weights</strong> come from the profile's <code>weight_modifiers</code>. For{" "}
                  {profile.name}: CVSS {profile.weights.cvss.toFixed(2)}, known-exploited{" "}
                  {profile.weights.kev.toFixed(2)}, EPSS {profile.weights.epss.toFixed(2)}.
                </p>
                <p>
                  <strong>Context modifiers</strong> are bounded to ±12 points in total, so they
                  cannot overturn strong evidence. A context field that is not supplied contributes
                  exactly 0 — exposure is never assumed. Importance is <em>inferred</em> for products
                  listed in <code>critical_products</code>, and labelled as inferred everywhere.
                </p>
                <p>
                  <strong>Uncertainty adjustment</strong> = 12 × (1 − certainty) × risk-appetite
                  factor. Certainty is HIGH 1.0, MEDIUM 0.8, LOW 0.5. Risk-appetite factors:
                  zero-tolerance 1.00, low 0.85, moderate 0.70, high 0.55 — a conservative
                  organisation applies the full penalty to unverified evidence; a risk-tolerant one
                  discounts it less harshly.
                </p>
                <p>
                  <strong>Priority vs confidence.</strong> {GLOSSARY.priority} {GLOSSARY.confidence}
                </p>
                <p>
                  <strong>Relevance first.</strong> Products outside the profile are never scored
                  into the Top 5; they are retained in the Excluded view with a reason.
                </p>
                <p>
                  <strong>Tie-breakers</strong> in order: known-exploited, EPSS, CVSS, confidence,
                  match confidence, CVE ID, product — fully deterministic, never random.
                </p>
              </div>
              <AuditTable
                candidates={result.audit.filter((c) => c.scopeTier === 0)}
                emptyMessage="No in-scope candidate for this organisation."
              />
            </section>
          ) : null}

          {tab === "Personalisation" ? <PersonalisationPanel report={personalisation} /> : null}

          {tab === "Data quality" ? (
            <DataQualityPanel
              dataset={supplied.dataset.validation}
              profiles={supplied.profileValidation}
            />
          ) : null}

          {tab === "Validation" && negative ? (
            <ValidationPanel
              gold={gold}
              negative={negative}
              generalisation={generalisation}
              datasetSummary={supplied.dataset.summary}
              datasetErrors={supplied.dataset.errors}
              profileErrors={supplied.profileErrors}
            />
          ) : null}

          {tab === "Audit" ? (
            <section>
              <SectionTitle hint="Every candidate with its match tier, version status, confidence, modifiers and score.">
                Full audit trail ({result.audit.length} records)
              </SectionTitle>
              <AuditTable candidates={result.audit} emptyMessage="No records." />
            </section>
          ) : null}
        </div>

        <footer className="mt-10 border-t border-border py-6 text-xs text-muted-foreground">
          Data source: the supplied offline files (vulnerabilities.csv, profiles.json,
          gold_set.csv). No live NVD, CISA or EPSS lookups, no scanning, no exploitation — this tool
          only reads, ranks and explains the supplied records.
        </footer>
      </main>

      <DetailSheet item={detail} onClose={() => setDetail(null)} />
    </div>
  );
}
