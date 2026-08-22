/**
 * Vendor / product / version matching + deterministic confidence model.
 * Matching is structural only: it never searches free-text descriptions.
 */
import { MATCHING_CONFIG } from "./config";
import { compareVersions, parseVersionParts, productTokens } from "./normalize";
import type {
  ConfidenceLabel,
  MatchStatus,
  OrgTechnology,
  VersionStatus,
  VulnerabilityRecord,
} from "./types";

export interface ProductMatch {
  status: MatchStatus;
  method: string;
  confidence: number;
}

function aliasTarget(normalized: string): string {
  return MATCHING_CONFIG.productAliases[normalized] ?? normalized;
}

/** Vendor comparison is only performed when BOTH sides supply a vendor. */
export function matchVendor(
  record: VulnerabilityRecord,
  tech: OrgTechnology,
): { status: MatchStatus; method: string } {
  const cveVendor = record.vendorNormalized ?? "";
  const orgVendor = tech.vendor ? tech.vendor.toLowerCase().trim() : "";
  if (!cveVendor || !orgVendor) return { status: "UNCERTAIN", method: "vendor_not_supplied" };
  if (cveVendor === orgVendor) return { status: "MATCHED", method: "vendor_normalized_exact" };
  return { status: "NO_MATCH", method: "vendor_mismatch" };
}

export function matchProduct(record: VulnerabilityRecord, tech: OrgTechnology): ProductMatch {
  const cve = record.productNormalized;
  const org = tech.productNormalized;
  if (!cve || !org) return { status: "NO_MATCH", method: "product_not_supplied", confidence: 0 };

  if (cve === org)
    return {
      status: "MATCHED",
      method: "normalized_exact",
      confidence: MATCHING_CONFIG.confidence.normalizedExact,
    };

  if (aliasTarget(cve) === aliasTarget(org))
    return {
      status: "MATCHED",
      method: "documented_alias",
      confidence: MATCHING_CONFIG.confidence.aliasExact,
    };

  // Controlled token-subset check (not fuzzy): every org token must appear in
  // the CVE product name, and at least two tokens must be shared.
  const cveTokens = productTokens(record.productName);
  const orgTokens = productTokens(tech.product);
  const shared = orgTokens.filter((t) => cveTokens.includes(t));
  if (orgTokens.length > 1 && shared.length === orgTokens.length)
    return {
      status: "UNCERTAIN",
      method: "token_subset",
      confidence: MATCHING_CONFIG.confidence.tokenSubset,
    };

  return { status: "NO_MATCH", method: "no_product_match", confidence: 0 };
}

export interface VersionEvaluation {
  status: VersionStatus;
  explanation: string;
}

/** Never guesses. Any ambiguity resolves to NEEDS_VERIFICATION. */
export function evaluateVersion(
  record: VulnerabilityRecord,
  tech: OrgTechnology,
): VersionEvaluation {
  const hasRange = !!(record.versionStart || record.versionEnd || record.versionNote);
  if (!hasRange)
    return {
      status: "VERSION_NOT_PROVIDED",
      explanation:
        "The supplied vulnerability dataset contains no affected-version fields, so version applicability cannot be evaluated.",
    };
  if (!tech.version)
    return {
      status: "NEEDS_VERIFICATION",
      explanation:
        "The organisation profile does not state an installed version, so version applicability must be verified.",
    };
  if (record.versionNote && !record.versionStart && !record.versionEnd)
    return {
      status: "NEEDS_VERIFICATION",
      explanation: `The affected range is expressed only as a free-text note ("${record.versionNote}") and cannot be safely interpreted.`,
    };
  if (!parseVersionParts(tech.version))
    return {
      status: "NEEDS_VERIFICATION",
      explanation: `Installed version "${tech.version}" uses a syntax that cannot be compared safely.`,
    };

  const startCmp = record.versionStart ? compareVersions(tech.version, record.versionStart) : 0;
  const endCmp = record.versionEnd ? compareVersions(tech.version, record.versionEnd) : 0;
  if (startCmp === null || endCmp === null)
    return {
      status: "NEEDS_VERIFICATION",
      explanation: "The affected version range uses a syntax that cannot be compared safely.",
    };
  if (startCmp >= 0 && endCmp <= 0)
    return {
      status: "AFFECTED",
      explanation: `Installed version ${tech.version} falls inside the affected range ${record.versionStart ?? "*"} – ${record.versionEnd ?? "*"}.`,
    };
  return {
    status: "NOT_AFFECTED",
    explanation: `Installed version ${tech.version} falls outside the affected range ${record.versionStart ?? "*"} – ${record.versionEnd ?? "*"}.`,
  };
}

/**
 * Confidence = how certain we are that the CVE applies. It is deliberately
 * separate from priority (how urgently the organisation should care).
 */
export function deriveConfidence(
  match: ProductMatch,
  versionStatus: VersionStatus,
  record: VulnerabilityRecord,
): { label: ConfidenceLabel; reasons: string[] } {
  const reasons: string[] = [];
  const missingSignals = [record.cvss === null, record.epss === null, record.kev === null].filter(
    Boolean,
  ).length;

  if (match.status === "MATCHED" && versionStatus === "AFFECTED") {
    reasons.push("Product matched and the installed version is inside the affected range.");
    return { label: missingSignals >= 2 ? "MEDIUM" : "HIGH", reasons };
  }
  if (match.status === "MATCHED" && versionStatus === "NOT_AFFECTED") {
    reasons.push("Product matched but the installed version is outside the affected range.");
    return { label: "LOW", reasons };
  }
  if (match.status === "MATCHED") {
    reasons.push(
      versionStatus === "VERSION_NOT_PROVIDED"
        ? "Product matched; no version data is supplied by the dataset, so applicability is unverified."
        : "Product matched; the installed version could not be verified.",
    );
    if (missingSignals >= 2) {
      reasons.push("Two or more evidence signals (CVSS/KEV/EPSS) are missing from the record.");
      return { label: "LOW", reasons };
    }
    return { label: "MEDIUM", reasons };
  }
  reasons.push("Product association is uncertain (alias or partial name match).");
  return { label: "LOW", reasons };
}
