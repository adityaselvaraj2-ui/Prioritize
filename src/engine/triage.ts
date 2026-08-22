/**
 * Core pipeline:
 * profile -> validation -> vendor/product matching -> version validation ->
 * match confidence -> context enrichment -> personalised scoring -> dedupe ->
 * rank -> top 5 -> explanations -> safe next action -> source + confidence.
 *
 * The engine is a pure function of (profile, dataset). It never references
 * organisation names, never hard-codes CVEs, and is fully deterministic.
 */
import { THRESHOLDS } from "./config";
import { deriveConfidence, evaluateVersion, matchProduct, matchVendor } from "./matching";
import { computeScore } from "./scoring";
import { toResultItem } from "./explain";
import { CONFIDENCE_CONFIG } from "./config";
import type {
  Candidate,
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
    // 1..4 — match every organisation technology independently, keep the best.
    let best: Candidate | null = null;

    for (const tech of profile.technologies) {
      const vendor = matchVendor(record, tech);
      const product = matchProduct(record, tech);
      if (product.status === "NO_MATCH") continue;
      if (vendor.status === "NO_MATCH") continue; // structural vendor conflict

      const version = evaluateVersion(record, tech);
      const confidence = deriveConfidence(product, version.status, record);
      const breakdown = computeScore({
        record,
        profile,
        technology: tech,
        confidenceLabel: confidence.label,
      });

      const relevance: RelevanceState =
        version.status === "NOT_AFFECTED"
          ? "NOT_AFFECTED"
          : product.status === "MATCHED" && version.status === "AFFECTED"
            ? "CONFIRMED_MATCH"
            : product.status === "MATCHED"
              ? "LIKELY_MATCH"
              : "NEEDS_VERIFICATION";

      const candidate: Candidate = {
        cveId: record.cveId,
        productName: record.productName,
        record,
        matchedTechnology: tech,
        matchStatus: product.status,
        matchMethod:
          vendor.status === "MATCHED" ? `${product.method}+${vendor.method}` : product.method,
        matchConfidence: product.confidence,
        versionStatus: version.status,
        versionExplanation: version.explanation,
        confidenceLabel: confidence.label,
        confidenceScore: CONFIDENCE_CONFIG.scores[confidence.label],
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
      // Out of scope: retained with an audit reason (drives the negative test).
      const breakdown = computeScore({
        record,
        profile,
        technology: null,
        confidenceLabel: "MEDIUM",
      });
      candidates.push({
        cveId: record.cveId,
        productName: record.productName,
        record,
        matchedTechnology: null,
        matchStatus: "NO_MATCH",
        matchMethod: "no_product_match",
        matchConfidence: 0,
        versionStatus: "VERSION_NOT_PROVIDED",
        versionExplanation:
          "Not evaluated: the affected product is not part of the organisation profile.",
        confidenceLabel: "LOW",
        confidenceScore: CONFIDENCE_CONFIG.scores.LOW,
        relevance: "EXCLUDED",
        scopeTier: 1,
        excludedReason: "Product does not match organisation technology.",
        score: breakdown.total,
        breakdown,
        mergedFromRows: [record.rowIndex],
      });
    } else {
      candidates.push(best);
    }
  }

  // 8 — dedupe by CVE + product, merging source rows without fabricating data.
  const deduped = dedupe(candidates);

  const inScope = deduped.filter((c) => c.scopeTier === 0);
  const outOfScope = deduped.filter((c) => c.scopeTier === 1);

  const actionable = inScope
    .filter((c) => c.relevance === "CONFIRMED_MATCH" || c.relevance === "LIKELY_MATCH")
    .sort(compareCandidates);
  const verification = inScope
    .filter((c) => c.relevance === "NEEDS_VERIFICATION" || c.relevance === "NOT_AFFECTED")
    .sort(compareCandidates);

  // 9 — rank: high-confidence actionable items first, then items needing
  // verification, then (only when requested) out-of-scope records.
  const ranked = [
    ...actionable,
    ...verification,
    ...(options.includeOutOfScopeInRanking ? [...outOfScope].sort(compareCandidates) : []),
  ];

  const top = ranked.slice(0, topN);
  const top5 = top.map((c, i) => toResultItem(c, i + 1, profile));
  const needsVerification = verification
    .filter((c) => !top.includes(c))
    .map((c, i) => toResultItem(c, i + 1, profile));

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
    top5,
    needsVerification,
    excluded: outOfScope.sort(compareCandidates),
    audit: ranked.length ? [...ranked, ...(options.includeOutOfScopeInRanking ? [] : outOfScope.sort(compareCandidates))] : outOfScope,
  };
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
    const merged: Candidate = {
      ...winner,
      mergedFromRows: [...new Set([...existing.mergedFromRows, ...candidate.mergedFromRows])].sort(
        (a, b) => a - b,
      ),
    };
    map.set(key, merged);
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
  const cve = a.cveId.localeCompare(b.cveId);
  if (cve !== 0) return cve;
  return a.productName.localeCompare(b.productName);
}
