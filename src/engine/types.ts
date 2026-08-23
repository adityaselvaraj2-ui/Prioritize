/**
 * Core domain types for the Personalised Vulnerability Triage engine.
 *
 * All types are derived from the ACTUAL supplied file schemas:
 *   vulnerabilities.csv : cve_id,product_name,cvss_base_score,cisa_kev,first_epss
 *   gold_set.csv        : ...same + practitioner_rank_<key> columns
 *   profiles.json       : organizations[] with weight_modifiers + critical_products
 *
 * Optional fields (vendor, version_start/end, exposure, importance, service,
 * reference_url, source_snapshot_date) are supported ONLY when a future/unseen
 * file supplies them. They are never invented: every contextual field carries an
 * explicit availability state so the UI can be honest about what is unknown.
 */

/* ------------------------------------------------------- data availability -- */

export type DataAvailability =
  /** The source file supplied a usable value. */
  | "AVAILABLE"
  /** The source file has no such field/value at all. */
  | "NOT_SUPPLIED"
  /** A value exists but cannot be interpreted safely. */
  | "UNKNOWN"
  /** Derived from another supplied field (reason is always recorded). */
  | "INFERRED"
  /** A human must confirm before the value can be trusted. */
  | "NEEDS_VERIFICATION";

/** Value + provenance + availability for every contextual field. */
export interface FieldState<T> {
  value: T | null;
  status: DataAvailability;
  /** Where the value came from, e.g. "organisation profile: critical_products". */
  source: string;
  /** Why the status is what it is (mandatory for INFERRED / UNKNOWN). */
  reason?: string;
}

export function fieldState<T>(
  value: T | null,
  status: DataAvailability,
  source: string,
  reason?: string,
): FieldState<T> {
  return reason === undefined ? { value, status, source } : { value, status, source, reason };
}

/** True only when the field carries a value we may score on. */
export function hasValue<T>(field: FieldState<T>): boolean {
  return field.value !== null && (field.status === "AVAILABLE" || field.status === "INFERRED");
}

/* --------------------------------------------------------------- matching -- */

/** Explicit matching tiers. Weak matches never behave like exact matches. */
export type MatchTier =
  | "EXACT_MATCH"
  | "DOCUMENTED_ALIAS"
  | "CANONICAL_ID_MATCH"
  | "UNCERTAIN_MATCH"
  | "NO_MATCH";

export type VersionStatus =
  | "AFFECTED"
  | "NOT_AFFECTED"
  | "NEEDS_VERIFICATION"
  | "VERSION_NOT_SUPPLIED"
  | "NOT_APPLICABLE";

export type ConfidenceLabel = "HIGH" | "MEDIUM" | "LOW";

export type RelevanceState =
  | "CONFIRMED_MATCH"
  | "LIKELY_MATCH"
  | "NEEDS_VERIFICATION"
  | "NOT_AFFECTED"
  | "EXCLUDED";

export type PriorityLabel = "Critical" | "High" | "Medium" | "Low";

/* ----------------------------------------------------------------- records -- */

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
  vendor: FieldState<string>;
  version: FieldState<string>;
  service: FieldState<string>;
  exposure: FieldState<string>;
  importance: FieldState<string>;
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

import type { RankGap } from "./compare";
import type { ValidationIssue } from "./validation";

/* ------------------------------------------------------------------ score -- */

export interface ScoreBreakdownLine {
  label: string;
  value: number;
  detail: string;
  /** Availability of the input behind this line (drives honest UI wording). */
  status: DataAvailability;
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
  matchTier: MatchTier;
  matchMethod: string;
  matchConfidence: number;
  /** Registry identity this match resolved to, when the product is registered. */
  canonicalId: string | null;
  /** Human-auditable evidence for the match (original + normalised + route). */
  matchEvidence: string[];
  vendorComparison: string;
  versionStatus: VersionStatus;
  versionExplanation: string;
  confidenceLabel: ConfidenceLabel;
  confidenceScore: number;
  confidenceReasons: string[];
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
  priority: PriorityLabel;
  /** Priority label as shown to the user; "Needs verification" when applicable. */
  priorityDisplay: PriorityLabel | "Needs verification";
  score: number;
  confidence: ConfidenceLabel;
  confidenceReasons: string[];
  relevance: RelevanceState;
  matchedContext: {
    matchedOrgProduct: string | null;
    matchedCveProduct: string;
    matchTier: MatchTier;
    matchMethod: string;
    matchConfidence: number;
    vendorComparison: string;
    exposure: FieldState<string>;
    importance: FieldState<string>;
    installedVersion: FieldState<string>;
    versionStatus: VersionStatus;
  };
  evidence: {
    cvss: number | null;
    kev: boolean | null;
    epss: number | null;
    /** Plain-language renderings; original values are always kept above. */
    plain: { cvss: string; kev: string; epss: string };
  };
  scoreBreakdown: ScoreBreakdown;
  why: string[];
  impact: string;
  whatWeKnow: string[];
  whatWeDontKnow: string[];
  whatToVerify: string[];
  nextAction: string[];
  sources: { label: string; value: string }[];
  caveats: string[];
  /** Why this item ranks below the leader (null for the leader itself). */
  rankGap: RankGap | null;
  matchEvidence: string[];
}

export interface DataAvailabilityRow {
  field: string;
  status: DataAvailability;
  detail: string;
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
  /** What the system actually knows for this organisation + dataset. */
  dataAvailability: DataAvailabilityRow[];
  /** Structured validation issues encountered for this organisation. */
  validationIssues: ValidationIssue[];
  top5: TriageResultItem[];
  needsVerification: TriageResultItem[];
  excluded: Candidate[];
  audit: Candidate[];
}
