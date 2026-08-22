/**
 * Core domain types for the Personalised Vulnerability Triage engine.
 * All types are derived from the ACTUAL supplied file schemas:
 *   vulnerabilities.csv : cve_id,product_name,cvss_base_score,cisa_kev,first_epss
 *   gold_set.csv        : ...same + practitioner_rank_<key> columns
 *   profiles.json       : organizations[] with weight_modifiers + critical_products
 *
 * Optional fields (vendor, version_start/end, exposure, importance, reference_url,
 * source_snapshot_date) are supported ONLY if a future/unseen file supplies them.
 * They are never invented.
 */

export type MatchStatus = "MATCHED" | "UNCERTAIN" | "NO_MATCH";
export type VersionStatus =
  | "AFFECTED"
  | "NOT_AFFECTED"
  | "NEEDS_VERIFICATION"
  | "VERSION_NOT_PROVIDED";
export type ConfidenceLabel = "HIGH" | "MEDIUM" | "LOW";
export type RelevanceState =
  | "CONFIRMED_MATCH"
  | "LIKELY_MATCH"
  | "NEEDS_VERIFICATION"
  | "NOT_AFFECTED"
  | "EXCLUDED";

/** One row of the supplied vulnerability dataset, after validation. */
export interface VulnerabilityRecord {
  rowIndex: number;
  cveId: string;
  productName: string;
  productNormalized: string;
  /** null when the supplied cell is missing/unparseable (never guessed). */
  cvss: number | null;
  epss: number | null;
  kev: boolean | null;
  /** Optional columns — present only if the supplied CSV contains them. */
  vendor?: string | null;
  vendorNormalized?: string | null;
  versionStart?: string | null;
  versionEnd?: string | null;
  versionNote?: string | null;
  description?: string | null;
  referenceUrl?: string | null;
  sourceSnapshotDate?: string | null;
  /** Untouched original cells, for source traceability. */
  original: Record<string, string>;
  dataIssues: string[];
}

/** A single technology/asset entry belonging to an organisation. */
export interface OrgTechnology {
  product: string;
  productNormalized: string;
  vendor?: string | null;
  /** Installed version — null when the profile does not supply one. */
  version: string | null;
  service?: string | null;
  exposure: string; // normalised; "unknown" when not supplied
  importance: string; // normalised; "unknown" when not supplied
  /** Which profile field this technology came from (traceability). */
  sourceField: string;
}

export interface OrganisationProfile {
  orgId: string;
  name: string;
  sector: string | null;
  riskAppetite: string | null;
  weights: { cvss: number; kev: number; epss: number };
  weightsSupplied: boolean;
  technologies: OrgTechnology[];
  /** Untouched original profile object. */
  original: unknown;
  validationNotes: string[];
}

export interface ScoreBreakdownLine {
  label: string;
  value: number;
  detail: string;
}

export interface ScoreBreakdown {
  cvssContribution: number;
  kevContribution: number;
  epssContribution: number;
  exposureModifier: number;
  importanceModifier: number;
  uncertaintyPenalty: number;
  total: number;
  lines: ScoreBreakdownLine[];
  normalizedInputs: {
    cvssSignal: number | null;
    kevSignal: number | null;
    epssSignal: number | null;
  };
}

export interface Candidate {
  cveId: string;
  productName: string;
  record: VulnerabilityRecord;
  matchedTechnology: OrgTechnology | null;
  matchStatus: MatchStatus;
  matchMethod: string;
  matchConfidence: number;
  versionStatus: VersionStatus;
  versionExplanation: string;
  confidenceLabel: ConfidenceLabel;
  confidenceScore: number;
  relevance: RelevanceState;
  /** 0 = in organisation scope, 1 = out of scope (kept for audit + negative test). */
  scopeTier: 0 | 1;
  excludedReason: string | null;
  score: number;
  breakdown: ScoreBreakdown;
  mergedFromRows: number[];
}

export interface TriageResultItem {
  rank: number;
  cveId: string;
  productName: string;
  headline: string;
  priority: "Critical" | "High" | "Moderate" | "Low";
  score: number;
  confidence: ConfidenceLabel;
  relevance: RelevanceState;
  matchedContext: {
    matchedOrgProduct: string | null;
    matchedCveProduct: string;
    matchMethod: string;
    matchConfidence: number;
    exposure: string;
    importance: string;
    installedVersion: string | null;
    versionStatus: VersionStatus;
  };
  evidence: {
    cvss: number | null;
    kev: boolean | null;
    epss: number | null;
  };
  scoreBreakdown: ScoreBreakdown;
  why: string[];
  impact: string;
  nextAction: string[];
  sources: { label: string; value: string }[];
  caveats: string[];
}

export interface TriageSummary {
  totalVulnerabilities: number;
  candidatesAfterDedupe: number;
  matched: number;
  needsVerification: number;
  excluded: number;
  top5Count: number;
  shortfallNote: string | null;
}

export interface TriageResult {
  organisation: {
    orgId: string;
    name: string;
    sector: string | null;
    riskAppetite: string | null;
    weights: { cvss: number; kev: number; epss: number };
    weightsSupplied: boolean;
    technologies: OrgTechnology[];
    validationNotes: string[];
  };
  summary: TriageSummary;
  top5: TriageResultItem[];
  needsVerification: TriageResultItem[];
  excluded: Candidate[];
  audit: Candidate[];
}
