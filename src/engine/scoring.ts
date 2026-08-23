/**
 * Transparent, deterministic scoring engine.
 *
 *   BASE EVIDENCE SCORE  (organisation weights x CVSS/KEV/EPSS)
 * + BOUNDED CONTEXT MODIFIERS (exposure, importance — only when supplied)
 * - UNCERTAINTY PENALTY (match/version confidence, scaled by risk appetite)
 * = PRIORITY SCORE (0..100)
 *
 * Each concept is counted exactly once. Context modifiers are bounded so they
 * cannot overturn strong evidence, and unavailable context contributes 0.
 */
import {
  CONFIDENCE_CONFIG,
  EXPOSURE_CONFIG,
  IMPORTANCE_CONFIG,
  SCORING_CONFIG,
  THRESHOLDS,
} from "./config";
import { hasValue } from "./types";
import type {
  ConfidenceLabel,
  DataAvailability,
  FieldState,
  OrgTechnology,
  OrganisationProfile,
  PriorityLabel,
  ScoreBreakdown,
  VulnerabilityRecord,
} from "./types";

/** Modifier for a contextual field: 0 whenever the value is not usable. */
function contextModifier(
  field: FieldState<string> | undefined,
  table: Record<string, number>,
): { value: number; status: DataAvailability; detail: string } {
  if (!field) return { value: 0, status: "NOT_SUPPLIED", detail: "not applicable" };
  if (!hasValue(field))
    return {
      value: 0,
      status: field.status,
      detail: `${field.status.toLowerCase().replace(/_/g, " ")} — contributes 0 (never invented)`,
    };
  // Keys are compared in normalised form so "internet-facing" and
  // "internet facing" resolve to the same configured category.
  const key = (field.value ?? "").toLowerCase().replace(/[-_]+/g, " ").trim();
  const modifier = table[key];
  if (modifier === undefined)
    return {
      value: 0,
      status: "UNKNOWN",
      detail: `value "${key}" is not a configured category — contributes 0`,
    };
  return {
    value: modifier,
    status: field.status,
    detail: `"${key}" (${field.source}${field.status === "INFERRED" ? ", inferred" : ""})`,
  };
}

export function exposureModifier(field: FieldState<string> | undefined): number {
  return contextModifier(field, EXPOSURE_CONFIG).value;
}

export function importanceModifier(field: FieldState<string> | undefined): number {
  return contextModifier(field, IMPORTANCE_CONFIG).value;
}

export function appetiteFactor(riskAppetite: string | null): number {
  if (!CONFIDENCE_CONFIG.applyRiskAppetite) return 1;
  const key = (riskAppetite ?? "").toLowerCase().replace(/[-_]+/g, " ").trim();
  return CONFIDENCE_CONFIG.appetitePenaltyFactor[key] ?? CONFIDENCE_CONFIG.defaultAppetiteFactor;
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

  const exposure = contextModifier(technology?.exposure, EXPOSURE_CONFIG);
  const importance = contextModifier(technology?.importance, IMPORTANCE_CONFIG);

  // Bound the whole contextual layer so it can never dominate the evidence.
  const contextRaw = exposure.value + importance.value;
  const contextCap = SCORING_CONFIG.maxContextBonus;
  const contextScale = Math.abs(contextRaw) > contextCap ? contextCap / Math.abs(contextRaw) : 1;
  const exposureContribution = exposure.value * contextScale;
  const importanceContribution = importance.value * contextScale;

  const certainty = CONFIDENCE_CONFIG.scores[confidenceLabel];
  const factor = appetiteFactor(profile.riskAppetite);
  const uncertaintyPenalty = SCORING_CONFIG.maxUncertaintyPenalty * (1 - certainty) * factor;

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
      status: (record.cvss === null ? "NOT_SUPPLIED" : "AVAILABLE") as DataAvailability,
      detail:
        record.cvss === null
          ? "No CVSS supplied for this record; contributes 0."
          : `CVSS ${record.cvss}/10 → signal ${round(cvssSignal ?? 0, 3)} × weight ${round(w.cvss, 2)}`,
    },
    {
      label: "Known exploited (CISA KEV)",
      value: round(kevContribution),
      status: (record.kev === null ? "NOT_SUPPLIED" : "AVAILABLE") as DataAvailability,
      detail:
        record.kev === null
          ? "No KEV flag supplied for this record; contributes 0."
          : `Known exploited: ${record.kev ? "Yes" : "No"} → signal ${kevSignal} × weight ${round(w.kev, 2)}`,
    },
    {
      label: "EPSS exploitation likelihood",
      value: round(epssContribution),
      status: (record.epss === null ? "NOT_SUPPLIED" : "AVAILABLE") as DataAvailability,
      detail:
        record.epss === null
          ? "No EPSS supplied for this record; contributes 0."
          : `EPSS ${record.epss} (${(record.epss * 100).toFixed(1)}%) × weight ${round(w.epss, 2)}`,
    },
    {
      label: "Exposure context",
      value: round(exposureContribution),
      status: exposure.status,
      detail: technology
        ? `Exposure: ${exposure.detail}`
        : "Not applicable: product is outside the organisation profile.",
    },
    {
      label: "Service importance",
      value: round(importanceContribution),
      status: importance.status,
      detail: technology
        ? `Importance: ${importance.detail}`
        : "Not applicable: product is outside the organisation profile.",
    },
    {
      label: "Uncertainty adjustment",
      value: -round(uncertaintyPenalty),
      status: "AVAILABLE" as DataAvailability,
      detail: `Confidence ${confidenceLabel} (certainty ${certainty}) × risk-appetite factor ${factor}${
        CONFIDENCE_CONFIG.applyRiskAppetite ? "" : " (risk appetite disabled in configuration)"
      }`,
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

export function priorityLabel(score: number): PriorityLabel {
  if (score >= THRESHOLDS.priority.critical) return "Critical";
  if (score >= THRESHOLDS.priority.high) return "High";
  if (score >= THRESHOLDS.priority.medium) return "Medium";
  return "Low";
}

function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value));
}

function round(value: number, digits = 1): number {
  const factor = 10 ** digits;
  return Math.round(value * factor) / factor;
}
