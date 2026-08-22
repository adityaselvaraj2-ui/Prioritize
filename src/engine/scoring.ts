/**
 * Transparent, deterministic scoring engine.
 *
 *   BASE EVIDENCE SCORE  (organisation weights x CVSS/KEV/EPSS)
 * + BOUNDED CONTEXT MODIFIERS (exposure, importance)
 * - UNCERTAINTY PENALTY (match/version confidence, scaled by risk appetite)
 * = PRIORITY SCORE (0..100)
 *
 * Each concept is counted exactly once. Context modifiers are bounded so they
 * cannot overturn strong evidence.
 */
import {
  CONFIDENCE_CONFIG,
  EXPOSURE_CONFIG,
  IMPORTANCE_CONFIG,
  SCORING_CONFIG,
  THRESHOLDS,
} from "./config";
import type {
  ConfidenceLabel,
  OrgTechnology,
  OrganisationProfile,
  ScoreBreakdown,
  VulnerabilityRecord,
} from "./types";

export function exposureModifier(exposure: string): number {
  return EXPOSURE_CONFIG[exposure] ?? EXPOSURE_CONFIG["unknown"] ?? 0;
}

export function importanceModifier(importance: string): number {
  return IMPORTANCE_CONFIG[importance] ?? IMPORTANCE_CONFIG["unknown"] ?? 0;
}

export function appetiteFactor(riskAppetite: string | null): number {
  const key = (riskAppetite ?? "unknown").toLowerCase().trim();
  return CONFIDENCE_CONFIG.appetitePenaltyFactor[key] ??
    CONFIDENCE_CONFIG.appetitePenaltyFactor["unknown"] ??
    1;
}

export function computeScore(params: {
  record: VulnerabilityRecord;
  profile: OrganisationProfile;
  technology: OrgTechnology | null;
  confidenceLabel: ConfidenceLabel;
}): ScoreBreakdown {
  const { record, profile, technology, confidenceLabel } = params;
  const { scale } = SCORING_CONFIG;
  const w = profile.weights;

  const cvssSignal = record.cvss === null ? null : record.cvss / 10;
  const kevSignal = record.kev === null ? null : record.kev ? 1 : 0;
  const epssSignal = record.epss === null ? null : record.epss;

  const cvssContribution = (cvssSignal ?? 0) * w.cvss * scale;
  const kevContribution = (kevSignal ?? 0) * w.kev * scale;
  const epssContribution = (epssSignal ?? 0) * w.epss * scale;

  const rawExposure = technology ? exposureModifier(technology.exposure) : 0;
  const rawImportance = technology ? importanceModifier(technology.importance) : 0;
  // Bound the whole contextual layer so it can never dominate the evidence.
  const contextRaw = rawExposure + rawImportance;
  const contextCap = SCORING_CONFIG.maxContextBonus;
  const contextScale =
    Math.abs(contextRaw) > contextCap ? contextCap / Math.abs(contextRaw) : 1;
  const exposureContribution = rawExposure * contextScale;
  const importanceContribution = rawImportance * contextScale;

  const certainty = CONFIDENCE_CONFIG.scores[confidenceLabel];
  const uncertaintyPenalty =
    SCORING_CONFIG.maxUncertaintyPenalty * (1 - certainty) * appetiteFactor(profile.riskAppetite);

  const total = clamp(
    cvssContribution +
      kevContribution +
      epssContribution +
      exposureContribution +
      importanceContribution -
      uncertaintyPenalty,
    0,
    100,
  );

  const lines = [
    {
      label: "CVSS severity",
      value: round(cvssContribution),
      detail:
        record.cvss === null
          ? "No CVSS supplied for this record; contributes 0."
          : `CVSS ${record.cvss}/10 → signal ${round(cvssSignal ?? 0, 3)} × weight ${round(w.cvss, 2)}`,
    },
    {
      label: "CISA KEV (known exploited)",
      value: round(kevContribution),
      detail:
        record.kev === null
          ? "No KEV flag supplied for this record; contributes 0."
          : `KEV ${record.kev ? "true" : "false"} → signal ${kevSignal} × weight ${round(w.kev, 2)}`,
    },
    {
      label: "EPSS exploitation likelihood",
      value: round(epssContribution),
      detail:
        record.epss === null
          ? "No EPSS supplied for this record; contributes 0."
          : `EPSS ${record.epss} × weight ${round(w.epss, 2)}`,
    },
    {
      label: "Exposure context",
      value: round(exposureContribution),
      detail: technology
        ? `Exposure "${technology.exposure}"${technology.exposure === "unknown" ? " (not supplied by the profile → neutral)" : ""}`
        : "Not applicable: product is outside the organisation profile.",
    },
    {
      label: "Service importance",
      value: round(importanceContribution),
      detail: technology
        ? `Importance "${technology.importance}" (source: ${technology.sourceField})`
        : "Not applicable: product is outside the organisation profile.",
    },
    {
      label: "Uncertainty adjustment",
      value: -round(uncertaintyPenalty),
      detail: `Confidence ${confidenceLabel} (certainty ${certainty}) × risk-appetite factor ${appetiteFactor(profile.riskAppetite)}`,
    },
  ];

  return {
    cvssContribution: round(cvssContribution),
    kevContribution: round(kevContribution),
    epssContribution: round(epssContribution),
    exposureModifier: round(exposureContribution),
    importanceModifier: round(importanceContribution),
    uncertaintyPenalty: round(uncertaintyPenalty),
    total: round(total),
    lines,
    normalizedInputs: {
      cvssSignal: cvssSignal === null ? null : round(cvssSignal, 3),
      kevSignal,
      epssSignal: epssSignal === null ? null : round(epssSignal, 5),
    },
  };
}

export function priorityLabel(score: number): "Critical" | "High" | "Moderate" | "Low" {
  if (score >= THRESHOLDS.priority.critical) return "Critical";
  if (score >= THRESHOLDS.priority.high) return "High";
  if (score >= THRESHOLDS.priority.moderate) return "Moderate";
  return "Low";
}

function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value));
}

function round(value: number, digits = 1): number {
  const factor = 10 ** digits;
  return Math.round(value * factor) / factor;
}
