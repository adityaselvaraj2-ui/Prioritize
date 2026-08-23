/**
 * Vendor / product / version matching + deterministic confidence model.
 * Matching is structural only: it never searches free-text descriptions and
 * never uses fuzzy string distance.
 *
 * Tiers:
 *   EXACT_MATCH      normalised product (and vendor, when both supply one)
 *   DOCUMENTED_ALIAS alias explicitly listed in configuration
 *   UNCERTAIN_MATCH  controlled token relationship -> needs verification
 *   NO_MATCH         excluded
 */
import { MATCHING_CONFIG } from "./config";
import { compareVersions, parseVersionParts, productTokens } from "./normalize";
import { identityVendorAgrees, resolveIdentity } from "./identity";
import { hasValue } from "./types";
import type {
  ConfidenceLabel,
  MatchTier,
  OrgTechnology,
  VersionStatus,
  VulnerabilityRecord,
} from "./types";

export interface ProductMatch {
  tier: MatchTier;
  method: string;
  confidence: number;
  /** Registry identity, when both sides resolve to a registered product. */
  canonicalId: string | null;
  /** Original + normalised + route evidence, kept for the audit trail. */
  evidence: string[];
}

function aliasTarget(normalized: string): string {
  return MATCHING_CONFIG.productAliases[normalized] ?? normalized;
}


export type VendorComparison =
  | "vendor_match"
  | "vendor_conflict"
  | "vendor_not_supplied";

/** Vendor comparison is only performed when BOTH sides supply a vendor. */
export function matchVendor(
  record: VulnerabilityRecord,
  tech: OrgTechnology,
): VendorComparison {
  const cveVendor = record.vendorNormalized ?? "";
  const orgVendor = hasValue(tech.vendor) ? (tech.vendor.value ?? "").toLowerCase().trim() : "";
  if (!cveVendor || !orgVendor) return "vendor_not_supplied";
  return cveVendor === orgVendor ? "vendor_match" : "vendor_conflict";
}

export function matchProduct(record: VulnerabilityRecord, tech: OrgTechnology): ProductMatch {
  const cve = record.productNormalized;
  const org = tech.productNormalized;
  const c = MATCHING_CONFIG.tierConfidence;
  const base = (extra: string[] = []) => [
    `CVE product "${record.productName}" → normalised "${cve}"`,
    `Profile product "${tech.product}" → normalised "${org}"`,
    ...extra,
  ];
  if (!cve || !org)
    return {
      tier: "NO_MATCH",
      method: "product_not_supplied",
      confidence: 0,
      canonicalId: null,
      evidence: base(["One side supplies no product name, so no comparison is possible."]),
    };

  if (cve === org)
    return {
      tier: "EXACT_MATCH",
      method: "normalized_exact",
      confidence: c.EXACT_MATCH,
      canonicalId: resolveIdentity(cve)?.identity.canonicalId ?? null,
      evidence: base(["Normalised names are identical (exact identity)."]),
    };

  if (aliasTarget(cve) === aliasTarget(org))
    return {
      tier: "DOCUMENTED_ALIAS",
      method: "documented_alias",
      confidence: c.DOCUMENTED_ALIAS,
      canonicalId: resolveIdentity(aliasTarget(cve))?.identity.canonicalId ?? null,
      evidence: base([
        `Both names resolve to the configured alias target "${aliasTarget(cve)}".`,
      ]),
    };

  // Product Identity Registry: both sides resolve to the same registered
  // identity through a documented route (canonical name, alias, abbreviation or
  // identifier). The registry entry's reason is carried as evidence.
  const cveIdentity = resolveIdentity(cve);
  const orgIdentity = resolveIdentity(org);
  if (
    cveIdentity &&
    orgIdentity &&
    cveIdentity.identity.canonicalId === orgIdentity.identity.canonicalId
  ) {
    const vendorAgrees = identityVendorAgrees(cveIdentity.identity, record.vendor ?? null);
    return {
      tier: "CANONICAL_ID_MATCH",
      method: `canonical_id:${cveIdentity.identity.canonicalId}`,
      confidence: c.CANONICAL_ID_MATCH,
      canonicalId: cveIdentity.identity.canonicalId,
      evidence: base([
        `Both names resolve to registry identity ${cveIdentity.identity.canonicalId} (${cveIdentity.identity.canonicalProduct}).`,
        `Route: dataset name matched by ${cveIdentity.route} on "${cveIdentity.matchedOn}", profile name matched by ${orgIdentity.route} on "${orgIdentity.matchedOn}".`,
        `Registry reason: ${cveIdentity.identity.reason}`,
        vendorAgrees === null
          ? "Vendor agreement not evaluated: the registry or the record does not state a vendor."
          : vendorAgrees
            ? "Registry vendor agrees with the record vendor."
            : "Registry vendor disagrees with the record vendor — treat with caution.",
      ]),
    };
  }

  // Controlled token-subset check (not fuzzy): every organisation token must
  // appear in the CVE product name and at least `minSharedTokens` must match.
  const cveTokens = productTokens(record.productName);
  const orgTokens = productTokens(tech.product);
  const shared = orgTokens.filter((t) => cveTokens.includes(t));
  if (
    orgTokens.length >= MATCHING_CONFIG.minSharedTokens &&
    shared.length === orgTokens.length
  )
    return {
      tier: "UNCERTAIN_MATCH",
      method: "token_subset",
      confidence: c.UNCERTAIN_MATCH,
      canonicalId: null,
      evidence: base([
        `Every profile token (${orgTokens.join(", ")}) appears in the dataset product name, but the names are not identical and no registry identity links them.`,
      ]),
    };

  return {
    tier: "NO_MATCH",
    method: "no_product_match",
    confidence: 0,
    canonicalId: null,
    evidence: base(["No exact name, configured alias, registry identity or token relationship."]),
  };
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
  const installed = hasValue(tech.version) ? tech.version.value : null;

  if (!hasRange)
    return {
      status: "VERSION_NOT_SUPPLIED",
      explanation:
        "The supplied vulnerability dataset contains no affected-version fields, so version applicability could not be confirmed. The item is neither assumed affected nor assumed safe.",
    };
  if (!installed)
    return {
      status: "NEEDS_VERIFICATION",
      explanation:
        "The organisation profile does not state an installed version, so version applicability must be verified with the system owner.",
    };
  if (record.versionNote && !record.versionStart && !record.versionEnd)
    return {
      status: "NEEDS_VERIFICATION",
      explanation: `The affected range is expressed only as a free-text note ("${record.versionNote}") and cannot be safely interpreted.`,
    };
  if (!parseVersionParts(installed))
    return {
      status: "NEEDS_VERIFICATION",
      explanation: `Installed version "${installed}" uses a syntax that cannot be compared safely.`,
    };

  const startCmp = record.versionStart ? compareVersions(installed, record.versionStart) : 0;
  const endCmp = record.versionEnd ? compareVersions(installed, record.versionEnd) : 0;
  if (startCmp === null || endCmp === null)
    return {
      status: "NEEDS_VERIFICATION",
      explanation: "The affected version range uses a syntax that cannot be compared safely.",
    };
  if (startCmp >= 0 && endCmp <= 0)
    return {
      status: "AFFECTED",
      explanation: `Installed version ${installed} falls inside the affected range ${record.versionStart ?? "*"} – ${record.versionEnd ?? "*"}.`,
    };
  return {
    status: "NOT_AFFECTED",
    explanation: `Installed version ${installed} falls outside the affected range ${record.versionStart ?? "*"} – ${record.versionEnd ?? "*"}.`,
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
  vendor: VendorComparison = "vendor_not_supplied",
): { label: ConfidenceLabel; reasons: string[] } {
  const reasons: string[] = [];
  const missingSignals = [record.cvss === null, record.epss === null, record.kev === null].filter(
    Boolean,
  ).length;
  if (missingSignals >= 2)
    reasons.push("Two or more evidence signals (CVSS/KEV/EPSS) are missing from the record.");
  if (vendor === "vendor_match") reasons.push("Vendor name also matches the profile.");

  if (match.tier === "UNCERTAIN_MATCH") {
    reasons.unshift("Product association rests on a partial name relationship, not an exact name.");
    return { label: "LOW", reasons };
  }

  if (versionStatus === "NOT_AFFECTED") {
    reasons.unshift("Product matched but the installed version is outside the affected range.");
    return { label: "LOW", reasons };
  }

  if (versionStatus === "AFFECTED") {
    reasons.unshift("Product matched and the installed version is inside the affected range.");
    if (match.tier === "DOCUMENTED_ALIAS")
      return { label: missingSignals >= 2 ? "LOW" : "MEDIUM", reasons };
    if (match.tier === "CANONICAL_ID_MATCH") {
      reasons.push("Product identity comes from the documented identity registry.");
      return { label: missingSignals >= 2 ? "MEDIUM" : "HIGH", reasons };
    }
    return { label: missingSignals >= 2 ? "MEDIUM" : "HIGH", reasons };
  }

  // Product matched, version could not be established.
  reasons.unshift(
    versionStatus === "VERSION_NOT_SUPPLIED"
      ? "Product matched; no version data is supplied, so applicability is unverified."
      : "Product matched; the installed version could not be verified.",
  );
  if (match.tier === "CANONICAL_ID_MATCH")
    reasons.push("Product identity comes from the documented identity registry.");
  if (match.tier === "DOCUMENTED_ALIAS" || missingSignals >= 2) return { label: "LOW", reasons };
  return { label: "MEDIUM", reasons };
}
