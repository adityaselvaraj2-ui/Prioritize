/**
 * Core pipeline (pure function of profile + dataset):
 *
 *   ALL VULNERABILITIES -> NORMALISATION -> VENDOR MATCH -> PRODUCT MATCH ->
 *   VERSION STATUS -> CONFIDENCE -> ELIGIBILITY -> SCORING -> RANKING
 *
 * The engine never references organisation names, never hard-codes CVEs and is
 * fully deterministic. It is UI-independent: triage(profile, vulnerabilities).
 */
import { CONFIDENCE_CONFIG, THRESHOLDS } from "./config";
import { deriveConfidence, evaluateVersion, matchProduct, matchVendor } from "./matching";
import { computeScore } from "./scoring";
import { toResultItem } from "./explain";
import { hasValue } from "./types";
import { KNOWN_RISK_APPETITES, issue } from "./validation";
import type { ValidationIssue } from "./validation";
import type {
  Candidate,
  DataAvailabilityRow,
  OrganisationProfile,
  RelevanceState,
  TriageResult,
  VulnerabilityRecord,
} from "./types";

export interface TriageOptions {
  /** Include out-of-scope records in the ranked tail (used by gold-set evaluation). */
  includeOutOfScopeInRanking?: boolean;
  topN?: number;
}

export function triage(
  profile: OrganisationProfile,
  vulnerabilities: VulnerabilityRecord[],
  options: TriageOptions = {},
): TriageResult {
  const topN = options.topN ?? THRESHOLDS.topN;
  const candidates: Candidate[] = [];

  for (const record of vulnerabilities) {
    // Match every organisation technology independently, keep the best.
    let best: Candidate | null = null;

    for (const tech of profile.technologies) {
      const vendor = matchVendor(record, tech);
      const product = matchProduct(record, tech);
      if (product.tier === "NO_MATCH") continue;
      if (vendor === "vendor_conflict") continue; // structural vendor conflict

      const version = evaluateVersion(record, tech);
      const confidence = deriveConfidence(product, version.status, record, vendor);
      const breakdown = computeScore({
        record,
        profile,
        technology: tech,
        confidenceLabel: confidence.label,
      });

      const relevance: RelevanceState =
        version.status === "NOT_AFFECTED"
          ? "NOT_AFFECTED"
          : product.tier === "UNCERTAIN_MATCH"
            ? "NEEDS_VERIFICATION"
            : version.status === "AFFECTED"
              ? "CONFIRMED_MATCH"
              : version.status === "NEEDS_VERIFICATION"
                ? "NEEDS_VERIFICATION"
                : "LIKELY_MATCH";

      const candidate: Candidate = {
        cveId: record.cveId,
        productName: record.productName,
        record,
        matchedTechnology: tech,
        matchTier: product.tier,
        matchMethod: vendor === "vendor_match" ? `${product.method}+vendor_match` : product.method,
        matchConfidence: product.confidence,
        canonicalId: product.canonicalId,
        matchEvidence: product.evidence,
        vendorComparison: vendor,
        versionStatus: version.status,
        versionExplanation: version.explanation,
        confidenceLabel: confidence.label,
        confidenceScore: CONFIDENCE_CONFIG.scores[confidence.label],
        confidenceReasons: confidence.reasons,
        relevance,
        scopeTier: 0,
        excludedReason: null,
        score: breakdown.total,
        breakdown,
        mergedFromRows: [record.rowIndex],
      };

      if (!best || compareCandidates(candidate, best) < 0) best = candidate;
    }

    if (!best) {
      // Out of scope: retained with an explicit reason (drives the negative test).
      const breakdown = computeScore({
        record,
        profile,
        technology: null,
        confidenceLabel: "LOW",
      });
      candidates.push({
        cveId: record.cveId,
        productName: record.productName,
        record,
        matchedTechnology: null,
        matchTier: "NO_MATCH",
        matchMethod: "no_product_match",
        matchConfidence: 0,
        canonicalId: null,
        matchEvidence: [
          `CVE product "${record.productName}" → normalised "${record.productNormalized}"`,
          "No profile product, configured alias or registry identity relates to this product.",
        ],
        vendorComparison: "vendor_not_supplied",
        versionStatus: "NOT_APPLICABLE",
        versionExplanation:
          "Not evaluated: the affected product is not part of the organisation profile.",
        confidenceLabel: "LOW",
        confidenceScore: CONFIDENCE_CONFIG.scores.LOW,
        confidenceReasons: ["The affected product is not listed in the organisation profile."],
        relevance: "EXCLUDED",
        scopeTier: 1,
        excludedReason:
          "High severity is not enough: the organisation does not use the affected product.",
        score: breakdown.total,
        breakdown,
        mergedFromRows: [record.rowIndex],
      });
    } else {
      candidates.push(best);
    }
  }

  // Dedupe by CVE + product, merging source rows without fabricating data.
  const deduped = dedupe(candidates);

  const inScope = deduped.filter((c) => c.scopeTier === 0);
  const outOfScope = deduped.filter((c) => c.scopeTier === 1);

  const actionable = inScope
    .filter((c) => c.relevance === "CONFIRMED_MATCH" || c.relevance === "LIKELY_MATCH")
    .sort(compareCandidates);
  const verification = inScope
    .filter((c) => c.relevance === "NEEDS_VERIFICATION" || c.relevance === "NOT_AFFECTED")
    .sort(compareCandidates);

  // Rank: eligible actionable items first, then items needing verification,
  // then (only when explicitly requested) the out-of-scope tail.
  const ranked = [
    ...actionable,
    ...verification,
    ...(options.includeOutOfScopeInRanking ? [...outOfScope].sort(compareCandidates) : []),
  ];

  const top = ranked.slice(0, topN);
  const leader = ranked[0] ?? null;
  const top5 = top.map((c, i) => toResultItem(c, i + 1, profile, leader));
  const needsVerification = verification
    .filter((c) => !top.includes(c))
    .map((c, i) => toResultItem(c, i + 1, profile, leader));

  return {
    organisation: {
      orgId: profile.orgId,
      name: profile.name,
      sector: profile.sector,
      riskAppetite: profile.riskAppetite,
      weights: profile.weights,
      weightsSupplied: profile.weightsSupplied,
      technologies: profile.technologies,
      validationNotes: profile.validationNotes,
    },
    summary: {
      totalVulnerabilities: vulnerabilities.length,
      candidatesAfterDedupe: deduped.length,
      matched: inScope.length,
      needsVerification: verification.length,
      excluded: outOfScope.length,
      top5Count: top5.length,
      shortfallNote:
        top5.length < topN
          ? `Only ${top5.length} candidate${top5.length === 1 ? "" : "s"} could be derived from the supplied data for this organisation. No additional results were fabricated.`
          : null,
    },
    dataAvailability: describeAvailability(profile, vulnerabilities),
    validationIssues: collectProfileIssues(profile),
    top5,
    needsVerification,
    excluded: outOfScope.sort(compareCandidates),
    audit: [
      ...ranked,
      ...(options.includeOutOfScopeInRanking ? [] : [...outOfScope].sort(compareCandidates)),
    ],
  };
}

/** Structured, non-fatal issues detected for this organisation profile. */
export function collectProfileIssues(profile: OrganisationProfile): ValidationIssue[] {
  const issues: ValidationIssue[] = [];
  if (profile.technologies.length === 0)
    issues.push(
      issue("EMPTY_PROFILE", "ERROR", "The profile lists no products, so nothing can be matched.", {
        record: profile.name,
        field: "critical_products/technologies",
      }),
    );
  if (!profile.weightsSupplied)
    issues.push(
      issue(
        "INVALID_WEIGHTS",
        "WARNING",
        "No weight_modifiers supplied; the documented equal-weight fallback was applied.",
        { record: profile.name, field: "weight_modifiers" },
      ),
    );
  const appetite = (profile.riskAppetite ?? "").toLowerCase().replace(/[-_]+/g, " ").trim();
  if (appetite && !KNOWN_RISK_APPETITES.includes(appetite as (typeof KNOWN_RISK_APPETITES)[number]))
    issues.push(
      issue(
        "UNKNOWN_RISK_APPETITE",
        "WARNING",
        `Risk appetite "${profile.riskAppetite}" is not a configured category; the documented default factor was used.`,
        { record: profile.name, field: "risk_appetite" },
      ),
    );
  profile.validationNotes.forEach((note) =>
    issues.push(issue("INVALID_PROFILE", "INFO", note, { record: profile.name, field: null })),
  );
  return issues;
}

/** What the system actually knows, computed from the supplied files only. */
export function describeAvailability(
  profile: OrganisationProfile,
  records: VulnerabilityRecord[],
): DataAvailabilityRow[] {
  const count = (predicate: (r: VulnerabilityRecord) => boolean) => records.filter(predicate).length;
  const techs = profile.technologies;
  const withExposure = techs.filter((t) => hasValue(t.exposure)).length;
  const withVersion = techs.filter((t) => hasValue(t.version)).length;
  const inferredImportance = techs.filter((t) => t.importance.status === "INFERRED").length;
  const explicitImportance = techs.filter((t) => t.importance.status === "AVAILABLE").length;
  const datasetHasRanges = records.some((r) => r.versionStart || r.versionEnd || r.versionNote);

  return [
    {
      field: "CVSS base score",
      status: count((r) => r.cvss !== null) ? "AVAILABLE" : "NOT_SUPPLIED",
      detail: `${count((r) => r.cvss !== null)} of ${records.length} dataset records supply a CVSS value.`,
    },
    {
      field: "Known exploited (CISA KEV)",
      status: count((r) => r.kev !== null) ? "AVAILABLE" : "NOT_SUPPLIED",
      detail: `${count((r) => r.kev === true)} records are flagged known-exploited; ${count((r) => r.kev === null)} have no KEV value.`,
    },
    {
      field: "EPSS likelihood",
      status: count((r) => r.epss !== null) ? "AVAILABLE" : "NOT_SUPPLIED",
      detail: `${count((r) => r.epss !== null)} of ${records.length} dataset records supply an EPSS value.`,
    },
    {
      field: "Affected version ranges (dataset)",
      status: datasetHasRanges ? "AVAILABLE" : "NOT_SUPPLIED",
      detail: datasetHasRanges
        ? "The dataset supplies affected-version fields, so version applicability is evaluated."
        : "The dataset supplies no affected-version fields, so version applicability cannot be evaluated.",
    },
    {
      field: "Installed versions (profile)",
      status: withVersion ? "AVAILABLE" : "NOT_SUPPLIED",
      detail: `${withVersion} of ${techs.length} profile products state an installed version.`,
    },
    {
      field: "Exposure / internet-facing",
      status: withExposure ? "AVAILABLE" : "NOT_SUPPLIED",
      detail: withExposure
        ? `${withExposure} of ${techs.length} profile products state exposure.`
        : "No exposure information is supplied; exposure contributes 0 and is never assumed.",
    },
    {
      field: "Service importance",
      status: explicitImportance
        ? "AVAILABLE"
        : inferredImportance
          ? "INFERRED"
          : "NOT_SUPPLIED",
      detail: `${explicitImportance} explicit, ${inferredImportance} inferred from critical_products.`,
    },
    {
      field: "Organisation weights",
      status: profile.weightsSupplied ? "AVAILABLE" : "NOT_SUPPLIED",
      detail: profile.weightsSupplied
        ? `Read from the profile: CVSS ${profile.weights.cvss.toFixed(2)}, KEV ${profile.weights.kev.toFixed(2)}, EPSS ${profile.weights.epss.toFixed(2)}.`
        : "No weight_modifiers supplied; documented equal-weight fallback applied.",
    },
  ];
}

/** Deduplicate by CVE + normalised product, keeping the strongest evidence. */
export function dedupe(candidates: Candidate[]): Candidate[] {
  const map = new Map<string, Candidate>();
  for (const candidate of candidates) {
    const key = `${candidate.cveId}::${candidate.record.productNormalized}`;
    const existing = map.get(key);
    if (!existing) {
      map.set(key, { ...candidate, mergedFromRows: [...candidate.mergedFromRows] });
      continue;
    }
    const winner = compareCandidates(candidate, existing) < 0 ? candidate : existing;
    map.set(key, {
      ...winner,
      mergedFromRows: [...new Set([...existing.mergedFromRows, ...candidate.mergedFromRows])].sort(
        (a, b) => a - b,
      ),
    });
  }
  return [...map.values()];
}

/** Deterministic ordering — no randomness, documented tie-breakers. */
export function compareCandidates(a: Candidate, b: Candidate): number {
  if (a.scopeTier !== b.scopeTier) return a.scopeTier - b.scopeTier;
  if (b.score !== a.score) return b.score - a.score;
  const kev = Number(b.record.kev === true) - Number(a.record.kev === true);
  if (kev !== 0) return kev;
  const epss = (b.record.epss ?? -1) - (a.record.epss ?? -1);
  if (epss !== 0) return epss;
  const cvss = (b.record.cvss ?? -1) - (a.record.cvss ?? -1);
  if (cvss !== 0) return cvss;
  const conf = b.confidenceScore - a.confidenceScore;
  if (conf !== 0) return conf;
  const match = b.matchConfidence - a.matchConfidence;
  if (match !== 0) return match;
  const cve = a.cveId.localeCompare(b.cveId);
  if (cve !== 0) return cve;
  return a.productName.localeCompare(b.productName);
}
