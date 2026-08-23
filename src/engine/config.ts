/**
 * Single configuration layer. No magic numbers elsewhere in the engine.
 * Every value here is documented so a reviewer can audit the design decisions.
 */

export const SCORING_CONFIG = {
  /** Evidence score is expressed on a 0-100 scale for readability. */
  scale: 100,
  /** Fallback weights used ONLY when a profile supplies no weight_modifiers. */
  defaultWeights: { cvss: 1 / 3, kev: 1 / 3, epss: 1 / 3 },
  /** Maximum total contribution of the bounded contextual layer. */
  maxContextBonus: 12,
  /** Maximum uncertainty penalty (applied against match/version confidence). */
  maxUncertaintyPenalty: 12,
} as const;

export const MATCHING_CONFIG = {
  /**
   * Documented, conservative aliases. Key and value are normalised product
   * strings. Aliases exist for defensible vendor/product naming variants only;
   * unrelated products are never merged and fuzzy matching is never used.
   */
  productAliases: {
    "identity provider": "identity provider saas",
    idp: "identity provider saas",
    "core banking": "core banking framework",
    waf: "web application firewall",
    "cloud database": "cloud database engine",
    "iot gateway": "embedded iot gateway",
    "router os": "enterprise router os",
  } as Record<string, string>,
  /** Confidence per matching tier. Weak tiers can never look like exact ones. */
  tierConfidence: {
    EXACT_MATCH: 1.0,
    /** Registry identity reached from both sides (documented reason recorded). */
    CANONICAL_ID_MATCH: 0.9,
    DOCUMENTED_ALIAS: 0.85,
    UNCERTAIN_MATCH: 0.6,
    NO_MATCH: 0,
  } as const,
  /** Minimum shared tokens before a token relationship is even considered. */
  minSharedTokens: 2,
} as const;

/**
 * Exposure modifiers. The supplied profiles.json contains NO exposure field, so
 * exposure is NOT_SUPPLIED for every technology and contributes exactly 0 —
 * exposure is never invented. An unseen profile that DOES supply exposure is
 * scored with the values below, with no code change.
 */
export const EXPOSURE_CONFIG: Record<string, number> = {
  "internet facing": 6,
  external: 6,
  public: 6,
  dmz: 3,
  internal: 0,
  isolated: -2,
  "air gapped": -2,
};

/**
 * Importance modifiers. The supplied profiles express importance structurally:
 * membership of `critical_products` INFERS importance "critical".
 */
export const IMPORTANCE_CONFIG: Record<string, number> = {
  critical: 5,
  high: 3,
  normal: 0,
  low: -2,
};

export const CONFIDENCE_CONFIG = {
  /** Numeric certainty that the CVE applies to this organisation. */
  scores: { HIGH: 1.0, MEDIUM: 0.8, LOW: 0.5 } as const,
  /**
   * Risk appetite scales how harshly unverified evidence is penalised.
   * Direction: a more conservative organisation applies the FULL penalty
   * (it wants verified evidence before acting), a risk-tolerant organisation
   * discounts unverified items less harshly. Configuration only — never tuned
   * against gold-set answers.
   */
  appetitePenaltyFactor: {
    "zero tolerance": 1.0,
    low: 0.85,
    moderate: 0.7,
    medium: 0.7,
    high: 0.55,
  } as Record<string, number>,
  /** Used when risk_appetite is absent or unrecognised. */
  defaultAppetiteFactor: 0.7,
  /** Set to false to disable the risk-appetite influence entirely. */
  applyRiskAppetite: true,
} as const;

export const THRESHOLDS = {
  /** Priority labels are derived from these thresholds, never ad hoc. */
  priority: { critical: 80, high: 60, medium: 40 },
  topN: 5,
} as const;

/**
 * Optional explicit gold-set column -> organisation mapping.
 * Keys are gold rank column keys (e.g. "bank"), values are org_id or exact name.
 * Left empty by default: mapping is resolved from the supplied files. Populate
 * only when a gold file uses labels that cannot be resolved from profile data.
 */
export const GOLD_SET_MAPPING: Record<string, string> = {};
