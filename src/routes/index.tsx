import { createFileRoute } from "@tanstack/react-router";
import { useMemo, useRef, useState } from "react";
import { Upload, RotateCcw, ShieldCheck } from "lucide-react";
import { getSuppliedData, parseProfileInput } from "@/engine/dataset";
import { triage } from "@/engine/triage";
import { evaluateGoldSet, runNegativeTest } from "@/engine/evaluation";
import type { OrganisationProfile } from "@/engine/types";
import { FindingCard } from "@/components/triage/FindingCard";
import { AuditTable } from "@/components/triage/AuditTable";
import { PersonalisationPanel } from "@/components/triage/PersonalisationPanel";
import { ValidationPanel } from "@/components/triage/ValidationPanel";
import { Field, Pill, SectionTitle, Stat } from "@/components/triage/primitives";
import { buildPersonalisationReport } from "@/engine/personalisation";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "Personalised Vulnerability Triage — Top 5 with evidence" },
      {
        name: "description",
        content:
          "Offline, deterministic decision support that ranks the five vulnerabilities each organisation should address first, with match confidence, score breakdown, sources and safe next steps.",
      },
      { property: "og:title", content: "Personalised Vulnerability Triage — Top 5 with evidence" },
      {
        property: "og:description",
        content:
          "Organisation-aware vulnerability prioritisation: product matching, version validation, confidence, explainable scoring and gold-set validation.",
      },
    ],
  }),
  component: TriagePage,
});

const TABS = ["Top 5", "Needs verification", "Excluded", "Scoring details", "Personalisation", "Validation", "Audit"] as const;
type Tab = (typeof TABS)[number];

function TriagePage() {
  const supplied = useMemo(() => getSuppliedData(), []);
  const [uploaded, setUploaded] = useState<OrganisationProfile[]>([]);
  const [uploadMessage, setUploadMessage] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string>(supplied.profiles[0]?.orgId ?? "");
  const [tab, setTab] = useState<Tab>("Top 5");
  const fileInput = useRef<HTMLInputElement>(null);

  const allProfiles = useMemo(() => [...supplied.profiles, ...uploaded], [supplied.profiles, uploaded]);
  const profile = allProfiles.find((p) => p.orgId === selectedId) ?? allProfiles[0];

  const result = useMemo(
    () => (profile ? triage(profile, supplied.dataset.records) : null),
    [profile, supplied.dataset.records],
  );

  const evaluations = useMemo(
    () => evaluateGoldSet(supplied.goldCsv, supplied.profiles),
    [supplied.goldCsv, supplied.profiles],
  );

  const negative = useMemo(() => {
    if (!profile) return null;
    return { ...runNegativeTest(profile, supplied.dataset.records), organisation: profile.name };
  }, [profile, supplied.dataset.records]);

  const personalisationReport = useMemo(
    () => buildPersonalisationReport(allProfiles, supplied.dataset.records),
    [allProfiles, supplied.dataset.records],
  );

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
    return { passed: true, pending: false, detail: `Loaded without code changes. ${checks.join(" ")}` };
  }, [uploaded, supplied.dataset.records]);

  async function handleUpload(file: File) {
    const text = await file.text();
    const parsed = parseProfileInput(text);
    if (parsed.parseError) {
      setUploadMessage(parsed.parseError);
      return;
    }
    if (parsed.profiles.length === 0) {
      setUploadMessage(parsed.errors[0] ?? "No valid organisation found in the uploaded file.");
      return;
    }
    const fresh = parsed.profiles.filter((p) => !allProfiles.some((existing) => existing.orgId === p.orgId));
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
        <p className="mt-2 text-muted-foreground">No valid organisation profile could be loaded.</p>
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
                Offline decision support · deterministic · defensive-only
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
              className="rounded-md border border-input bg-surface px-3 py-2 text-sm outline-none focus:ring-2 focus:ring-ring"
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
              onChange={(event) => {
                const file = event.target.files?.[0];
                if (file) void handleUpload(file);
                event.target.value = "";
              }}
            />
            <button
              type="button"
              onClick={() => fileInput.current?.click()}
              className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-2 text-sm font-medium text-primary-foreground transition-colors hover:bg-primary/90"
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
                }}
                className="inline-flex items-center gap-1.5 rounded-md border border-input px-3 py-2 text-sm font-medium hover:bg-accent"
              >
                <RotateCcw className="size-4" aria-hidden />
                Reset
              </button>
            ) : null}
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-5 py-6">
        {uploadMessage ? (
          <p className="panel mb-5 px-4 py-3 text-sm text-foreground">{uploadMessage}</p>
        ) : null}

        <section className="panel p-5">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="font-display text-xl text-foreground">{profile.name}</h2>
                <Pill>{profile.orgId}</Pill>
                {profile.sector ? <Pill tone="moderate">{profile.sector}</Pill> : null}
                {profile.riskAppetite ? <Pill tone="high">Risk appetite: {profile.riskAppetite}</Pill> : null}
              </div>
              <p className="mt-2 max-w-3xl text-sm text-muted-foreground">
                Ranking uses this organisation's own weights — CVSS {(profile.weights.cvss * 100).toFixed(0)}%, KEV{" "}
                {(profile.weights.kev * 100).toFixed(0)}%, EPSS {(profile.weights.epss * 100).toFixed(0)}%
                {profile.weightsSupplied ? " (read from the profile file)" : " (documented default: none supplied)"} —
                plus bounded context modifiers and an uncertainty penalty.
              </p>
            </div>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <Stat label="Dataset records" value={result.summary.totalVulnerabilities} hint="after validation" />
              <Stat label="In-scope candidates" value={result.summary.matched} hint="product matched to profile" />
              <Stat label="Needs verification" value={result.summary.needsVerification} />
              <Stat label="Out of scope" value={result.summary.excluded} hint="audited, not prioritised" />
            </div>
          </div>

          <div className="mt-4 grid gap-3 border-t border-border pt-4 sm:grid-cols-2 lg:grid-cols-4">
            {profile.technologies.map((tech) => (
              <div key={tech.productNormalized} className="rounded-md bg-surface-muted p-3">
                <p className="text-sm font-medium text-foreground">{tech.product}</p>
                <div className="mt-2 grid grid-cols-2 gap-2">
                  <Field label="Exposure" value={tech.exposure} />
                  <Field label="Importance" value={tech.importance} />
                  <Field label="Version" value={tech.version ?? "not supplied"} />
                  <Field label="Source field" value={tech.sourceField} />
                </div>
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
        </section>

        <nav className="mt-6 flex flex-wrap gap-1 border-b border-border" aria-label="Views">
          {TABS.map((name) => (
            <button
              key={name}
              type="button"
              onClick={() => setTab(name)}
              className={cn(
                "-mb-px border-b-2 px-3 py-2 text-sm font-medium transition-colors",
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
              <SectionTitle hint="Ranked by personalised evidence score. Highest-confidence, in-scope items compete first.">
                Top {result.top5.length} priorities for {profile.name}
              </SectionTitle>
              {result.summary.shortfallNote ? (
                <p className="panel px-4 py-3 text-sm text-foreground">{result.summary.shortfallNote}</p>
              ) : null}
              {result.top5.map((item) => (
                <FindingCard key={`${item.cveId}-${item.productName}`} item={item} defaultOpen={item.rank === 1} />
              ))}
            </section>
          ) : null}

          {tab === "Needs verification" ? (
            <section className="space-y-4">
              <SectionTitle hint="In-scope items whose applicability could not be confirmed from the supplied data. They are never silently dropped.">
                Needs verification ({result.needsVerification.length})
              </SectionTitle>
              {result.needsVerification.length === 0 ? (
                <p className="panel p-5 text-sm text-muted-foreground">
                  No in-scope candidate is currently in a verification-only state for this organisation.
                </p>
              ) : (
                result.needsVerification.slice(0, 25).map((item) => (
                  <FindingCard key={`${item.cveId}-${item.productName}`} item={item} />
                ))
              )}
            </section>
          ) : null}

          {tab === "Excluded" ? (
            <section>
              <SectionTitle hint="Retained for audit with an explicit exclusion reason — including high-CVSS records the organisation does not run.">
                Excluded records ({result.excluded.length})
              </SectionTitle>
              {negative ? (
                <p className="panel mb-4 px-4 py-3 text-sm text-foreground">
                  <strong>Negative test:</strong>{" "}
                  {negative.cveId
                    ? `${negative.cveId} (${negative.product}) carries CVSS ${negative.cvss} but is excluded — ${negative.reason} This is why the system is not a CVSS sort.`
                    : "No out-of-scope high-severity record was found for this organisation."}
                </p>
              ) : null}
              <AuditTable candidates={result.excluded} emptyMessage="Every dataset product matches this profile." />
            </section>
          ) : null}

          {tab === "Scoring details" ? (
            <section className="space-y-4">
              <SectionTitle hint="Deterministic formula, applied identically to every organisation.">
                Scoring methodology
              </SectionTitle>
              <div className="panel space-y-3 p-5 text-sm text-foreground">
                <p className="font-mono text-xs">
                  score = (cvss/10 × w_cvss + kev × w_kev + epss × w_epss) × 100 + exposure_modifier +
                  importance_modifier − uncertainty_penalty
                </p>
                <p>
                  <strong>Weights</strong> come from the profile's <code>weight_modifiers</code>. For {profile.name}:
                  CVSS {profile.weights.cvss.toFixed(2)}, KEV {profile.weights.kev.toFixed(2)}, EPSS{" "}
                  {profile.weights.epss.toFixed(2)}.
                </p>
                <p>
                  <strong>Context modifiers</strong> are bounded to ±12 points in total, so they cannot overturn strong
                  evidence. Exposure is neutral when the profile does not supply it — it is never invented. Importance
                  is structural: products listed in <code>critical_products</code> are treated as critical.
                </p>
                <p>
                  <strong>Uncertainty penalty</strong> = 12 × (1 − certainty) × risk-appetite factor. Certainty is HIGH
                  1.0, MEDIUM 0.8, LOW 0.5. Confidence answers "does this apply to us?", the score answers "how urgent
                  is it?" — they are kept separate.
                </p>
                <p>
                  <strong>Relevance first.</strong> Products outside the profile are never scored into the Top 5; they
                  are retained in the Excluded view with a reason.
                </p>
                <p>
                  <strong>Tie-breakers</strong> in order: KEV, EPSS, CVSS, match confidence, CVE ID — fully
                  deterministic, never random.
                </p>
              </div>
              <AuditTable
                candidates={result.audit.filter((c) => c.scopeTier === 0)}
                emptyMessage="No in-scope candidate for this organisation."
              />
            </section>
          ) : null}

          {tab === "Personalisation" ? (
            <PersonalisationPanel report={personalisationReport} />
          ) : null}

          {tab === "Validation" && negative ? (
            <ValidationPanel
              evaluations={evaluations}
              negative={negative}
              generalisation={generalisation}
              datasetSummary={supplied.dataset.summary}
              datasetErrors={supplied.dataset.errors}
              profileErrors={supplied.profileErrors}
            />
          ) : null}

          {tab === "Audit" ? (
            <section>
              <SectionTitle hint="Every candidate with its match status, version status, confidence, modifiers, score and rank input.">
                Full audit trail ({result.audit.length} records)
              </SectionTitle>
              <AuditTable candidates={result.audit} emptyMessage="No records." />
            </section>
          ) : null}
        </div>

        <footer className="mt-10 border-t border-border py-6 text-xs text-muted-foreground">
          Data source: the supplied offline files (vulnerabilities.csv, profiles.json, gold_set.csv). No live NVD, CISA
          or EPSS lookups, no scanning, no exploitation — this tool only reads and explains the supplied records.
        </footer>
      </main>
    </div>
  );
}
