/**
 * Structured data-contract validation.
 *
 * Every input is treated as untrusted. Problems are reported as structured
 * issues with a stable machine-readable code, so one malformed record can never
 * corrupt ranking or crash the application: the record is either repaired
 * conservatively (value treated as NOT SUPPLIED) or rejected with a reason.
 */

export type ValidationSeverity = "ERROR" | "WARNING" | "INFO";

export type ValidationCode =
  | "MISSING_REQUIRED_COLUMN"
  | "MISSING_IDENTITY"
  | "MALFORMED_ROW"
  | "INVALID_CVSS"
  | "INVALID_EPSS"
  | "INVALID_KEV"
  | "DUPLICATE_RECORD"
  | "INVALID_PROFILE"
  | "INVALID_WEIGHTS"
  | "UNKNOWN_RISK_APPETITE"
  | "EMPTY_PROFILE"
  | "UNKNOWN_PROFILE_FIELD"
  | "INVALID_JSON";

export interface ValidationIssue {
  code: ValidationCode;
  severity: ValidationSeverity;
  /** Source field/column the issue relates to, when applicable. */
  field: string | null;
  /** Record identity (CVE id, row reference or organisation name). */
  record: string | null;
  message: string;
}

export function issue(
  code: ValidationCode,
  severity: ValidationSeverity,
  message: string,
  where: { field?: string | null; record?: string | null } = {},
): ValidationIssue {
  return {
    code,
    severity,
    field: where.field ?? null,
    record: where.record ?? null,
    message,
  };
}

export interface ValidationReport {
  issues: ValidationIssue[];
  errorCount: number;
  warningCount: number;
  infoCount: number;
}

export function summariseIssues(issues: ValidationIssue[]): ValidationReport {
  return {
    issues,
    errorCount: issues.filter((i) => i.severity === "ERROR").length,
    warningCount: issues.filter((i) => i.severity === "WARNING").length,
    infoCount: issues.filter((i) => i.severity === "INFO").length,
  };
}

/** Human-readable rendering used for legacy string error lists and the UI. */
export function formatIssue(item: ValidationIssue): string {
  const scope = [item.record, item.field].filter(Boolean).join(" · ");
  return scope ? `[${item.code}] ${scope}: ${item.message}` : `[${item.code}] ${item.message}`;
}

/** Numeric range guard producing an issue instead of a silent coercion. */
export function validateRange(
  raw: string,
  parsed: number | null,
  bounds: { min: number; max: number },
  meta: { code: ValidationCode; field: string; record: string },
): ValidationIssue | null {
  if (!raw.trim()) return null;
  if (parsed !== null) return null;
  const numeric = Number(raw.trim());
  const detail = Number.isFinite(numeric)
    ? `value ${numeric} is outside the allowed range ${bounds.min}–${bounds.max}`
    : `value "${raw.trim()}" is not numeric`;
  return issue(
    meta.code,
    "WARNING",
    `${detail}; treated as not supplied rather than guessed.`,
    { field: meta.field, record: meta.record },
  );
}

export const KNOWN_PROFILE_FIELDS = [
  "org_id",
  "profile_id",
  "id",
  "name",
  "sector",
  "risk_appetite",
  "weight_modifiers",
  "weights",
  "critical_products",
  "technologies",
] as const;

export const KNOWN_RISK_APPETITES = [
  "zero tolerance",
  "low",
  "moderate",
  "medium",
  "high",
] as const;
