/**
 * Structured data-contract validation: what was rejected, repaired or ignored.
 * Every input is treated as untrusted. A malformed value is either rejected
 * with a reason or conservatively treated as not supplied — it is never
 * guessed, and it can never corrupt the ranking.
 */

export type IssueSeverity = "ERROR" | "WARNING" | "INFO";

export interface ValidationIssue {
  code: string;
  severity: IssueSeverity;
  message: string;
  record?: string;
  field?: string;
}

export interface ValidationReport {
  errorCount: number;
  warningCount: number;
  infoCount: number;
  issues: ValidationIssue[];
}

/**
 * Build a ValidationReport from loader error/warning strings.
 * Converts flat string messages into structured, categorised issues.
 */
export function buildValidationReport(
  errors: string[],
  warnings: string[] = [],
  infos: string[] = [],
): ValidationReport {
  const issues: ValidationIssue[] = [
    ...errors.map((message) => parseIssue(message, "ERROR")),
    ...warnings.map((message) => parseIssue(message, "WARNING")),
    ...infos.map((message) => parseIssue(message, "INFO")),
  ];

  return {
    errorCount: issues.filter((i) => i.severity === "ERROR").length,
    warningCount: issues.filter((i) => i.severity === "WARNING").length,
    infoCount: issues.filter((i) => i.severity === "INFO").length,
    issues,
  };
}

/**
 * Build a ValidationReport from dataset and profile validation results.
 */
export function buildDataValidationReport(
  datasetErrors: string[],
  profileErrors: string[],
  datasetWarnings: string[] = [],
  profileWarnings: string[] = [],
): ValidationReport {
  return buildValidationReport(
    [...datasetErrors.map((e) => `[dataset] ${e}`), ...profileErrors.map((e) => `[profile] ${e}`)],
    [...datasetWarnings.map((w) => `[dataset] ${w}`), ...profileWarnings.map((w) => `[profile] ${w}`)],
  );
}

function parseIssue(message: string, defaultSeverity: IssueSeverity): ValidationIssue {
  // Try to extract a code from patterns like "Row 5 skipped: ..."
  const rowMatch = message.match(/^Row (\d+)/i);
  const record = rowMatch ? `Row ${rowMatch[1]}` : undefined;

  // Try to extract a field from patterns like "missing cvss_base_score"
  const fieldMatch = message.match(/missing\s+(\w+)/i);
  const field = fieldMatch?.[1];

  // Derive a machine-readable code
  const code = deriveCode(message);

  return { code, severity: defaultSeverity, message, record, field };
}

function deriveCode(message: string): string {
  const lower = message.toLowerCase();
  if (lower.includes("missing required column")) return "MISSING_COLUMN";
  if (lower.includes("missing") && lower.includes("skipped")) return "MISSING_IDENTITY";
  if (lower.includes("malformed")) return "MALFORMED_ROW";
  if (lower.includes("column count")) return "COLUMN_COUNT_MISMATCH";
  if (lower.includes("cvss")) return "CVSS_PARSE_ERROR";
  if (lower.includes("epss")) return "EPSS_PARSE_ERROR";
  if (lower.includes("kev")) return "KEV_PARSE_ERROR";
  if (lower.includes("weight")) return "WEIGHT_ADJUSTMENT";
  if (lower.includes("profile")) return "PROFILE_VALIDATION";
  if (lower.includes("not a json")) return "INVALID_JSON";
  if (lower.includes("failed validation")) return "SCHEMA_VIOLATION";
  return "DATA_QUALITY_ISSUE";
}
