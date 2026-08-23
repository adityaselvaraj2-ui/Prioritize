/**
 * Ingestion layer: safe CSV/JSON loading, schema validation, dataset profiling.
 * Original cell values are preserved on every record for traceability.
 */
import { z } from "zod";
import { fieldState } from "./types";
import type {
  OrgTechnology,
  OrganisationProfile,
  VulnerabilityRecord,
} from "./types";
import { SCORING_CONFIG } from "./config";
import {
  KNOWN_PROFILE_FIELDS,
  KNOWN_RISK_APPETITES,
  formatIssue,
  issue,
  summariseIssues,
  validateRange,
  type ValidationIssue,
  type ValidationReport,
} from "./validation";
import {
  canonicalizeText,
  normalizeEnumValue,
  normalizeProduct,
  normalizeVendor,
  normalizeVersion,
  parseBooleanCell,
  parseNumberCell,
} from "./normalize";

/* ------------------------------------------------------------------ CSV ---- */

/** Safe cell read: index signatures may be absent, so always fall back to "". */
export function cell(row: Record<string, string>, key: string): string {
  return row[key] ?? "";
}

export function parseCsv(text: string): { headers: string[]; rows: Record<string, string>[] } {
  const clean = text.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
  const lines = clean.split("\n").filter((line) => line.trim().length > 0);
  if (lines.length === 0) return { headers: [], rows: [] };
  const headers = splitCsvLine(lines[0] ?? "").map((h) => canonicalizeText(h).toLowerCase());
  const rows: Record<string, string>[] = [];
  for (let i = 1; i < lines.length; i += 1) {
    const cells = splitCsvLine(lines[i] ?? "");
    const row: Record<string, string> = {};
    headers.forEach((header, idx) => {
      row[header] = cells[idx] ?? "";
    });
    row["__malformed"] = cells.length === headers.length ? "" : "column_count_mismatch";
    rows.push(row);
  }
  return { headers, rows };
}


function splitCsvLine(line: string): string[] {
  const out: string[] = [];
  let current = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i += 1;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === "," && !inQuotes) {
      out.push(current);
      current = "";
    } else {
      current += ch;
    }
  }
  out.push(current);
  return out.map((cell) => cell.trim());
}

/* ------------------------------------------------- vulnerability dataset ---- */

export const REQUIRED_VULN_COLUMNS = ["cve_id", "product_name"] as const;

export interface DatasetLoadResult {
  records: VulnerabilityRecord[];
  headers: string[];
  /** Human-readable messages (rendered form of `validation.issues`). */
  errors: string[];
  /** Structured, machine-readable validation issues. */
  validation: ValidationReport;
  summary: DatasetSummary;
}

export interface DatasetSummary {
  rowCount: number;
  recordCount: number;
  columns: string[];
  missingValues: Record<string, number>;
  malformedRows: number;
  duplicateCveProduct: number;
  duplicateCveIds: number;
  uniqueProducts: string[];
  uniqueVendors: string[];
  cvssRange: [number | null, number | null];
  epssRange: [number | null, number | null];
  kevTrue: number;
  kevFalse: number;
  kevUnknown: number;
}

export function loadVulnerabilities(csvText: string): DatasetLoadResult {
  const { headers, rows } = parseCsv(csvText);
  const issues: ValidationIssue[] = [];
  for (const required of REQUIRED_VULN_COLUMNS) {
    if (!headers.includes(required))
      issues.push(
        issue("MISSING_REQUIRED_COLUMN", "ERROR", `Required column "${required}" is absent.`, {
          field: required,
        }),
      );
  }

  const records: VulnerabilityRecord[] = [];
  const missingValues: Record<string, number> = {};
  let malformedRows = 0;

  rows.forEach((row, index) => {
    const original: Record<string, string> = {};
    headers.forEach((h) => {
      original[h] = cell(row, h);
    });
    const malformed = cell(row, "__malformed");
    if (malformed) malformedRows += 1;

    headers.forEach((h) => {
      if (!canonicalizeText(cell(row, h))) missingValues[h] = (missingValues[h] ?? 0) + 1;
    });

    const cveId = canonicalizeText(cell(row, "cve_id")).toUpperCase();
    const productName = canonicalizeText(cell(row, "product_name"));
    const dataIssues: string[] = [];
    if (malformed) {
      dataIssues.push("Row column count did not match the header.");
      issues.push(
        issue("MALFORMED_ROW", "WARNING", "Row column count did not match the header.", {
          record: `row ${index + 2}`,
        }),
      );
    }

    // Never silently discard: a record is only rejected if it has no identity.
    if (!cveId || !productName) {
      issues.push(
        issue(
          "MISSING_IDENTITY",
          "ERROR",
          "Record has no usable identity and was rejected rather than guessed.",
          { record: `row ${index + 2}`, field: !cveId ? "cve_id" : "product_name" },
        ),
      );
      return;
    }

    const rawCvss = cell(row, "cvss_base_score") || cell(row, "cvss_score");
    const cvss = parseNumberCell(rawCvss, { min: 0, max: 10 });
    if (cvss === null && canonicalizeText(rawCvss)) {
      dataIssues.push("CVSS value could not be interpreted; treated as not supplied.");
      const found = validateRange(rawCvss, cvss, { min: 0, max: 10 }, {
        code: "INVALID_CVSS",
        field: "cvss_base_score",
        record: cveId,
      });
      if (found) issues.push(found);
    }
    const rawEpss = cell(row, "first_epss") || cell(row, "epss_score");
    const epss = parseNumberCell(rawEpss, { min: 0, max: 1 });
    if (epss === null && canonicalizeText(rawEpss)) {
      dataIssues.push("EPSS value could not be interpreted; treated as not supplied.");
      const found = validateRange(rawEpss, epss, { min: 0, max: 1 }, {
        code: "INVALID_EPSS",
        field: "first_epss",
        record: cveId,
      });
      if (found) issues.push(found);
    }
    const rawKev = cell(row, "cisa_kev") || cell(row, "in_kev");
    const kev = parseBooleanCell(rawKev);
    if (kev === null && canonicalizeText(rawKev)) {
      dataIssues.push("KEV value could not be interpreted; treated as not supplied.");
      issues.push(
        issue(
          "INVALID_KEV",
          "WARNING",
          `Value "${canonicalizeText(rawKev)}" is not a recognised boolean; treated as not supplied.`,
          { field: "cisa_kev", record: cveId },
        ),
      );
    }

    records.push({
      rowIndex: index + 2,
      cveId,
      productName,
      productNormalized: normalizeProduct(productName),
      cvss,
      epss,
      kev,
      vendor: headers.includes("vendor") ? canonicalizeText(cell(row, "vendor")) || null : null,
      vendorNormalized: headers.includes("vendor")
        ? normalizeVendor(cell(row, "vendor")) || null
        : null,
      versionStart: canonicalizeText(cell(row, "version_start")) || null,
      versionEnd: canonicalizeText(cell(row, "version_end")) || null,
      versionNote: canonicalizeText(cell(row, "version_note")) || null,
      description: canonicalizeText(cell(row, "description")) || null,
      referenceUrl: canonicalizeText(cell(row, "reference_url")) || null,
      sourceSnapshotDate: canonicalizeText(cell(row, "source_snapshot_date")) || null,
      original,
      dataIssues,

    });
  });

  const pairCounts = new Map<string, number>();
  const cveCounts = new Map<string, number>();
  records.forEach((r) => {
    const key = `${r.cveId}::${r.productNormalized}`;
    pairCounts.set(key, (pairCounts.get(key) ?? 0) + 1);
    cveCounts.set(r.cveId, (cveCounts.get(r.cveId) ?? 0) + 1);
  });

  const cvssValues = records.map((r) => r.cvss).filter((v): v is number => v !== null);
  const epssValues = records.map((r) => r.epss).filter((v): v is number => v !== null);

  const summary: DatasetSummary = {
    rowCount: rows.length,
    recordCount: records.length,
    columns: headers,
    missingValues,
    malformedRows,
    duplicateCveProduct: [...pairCounts.values()].filter((v) => v > 1).length,
    duplicateCveIds: [...cveCounts.values()].filter((v) => v > 1).length,
    uniqueProducts: [...new Set(records.map((r) => r.productName))].sort(),
    uniqueVendors: [...new Set(records.map((r) => r.vendor).filter(Boolean) as string[])].sort(),
    cvssRange: [
      cvssValues.length ? Math.min(...cvssValues) : null,
      cvssValues.length ? Math.max(...cvssValues) : null,
    ],
    epssRange: [
      epssValues.length ? Math.min(...epssValues) : null,
      epssValues.length ? Math.max(...epssValues) : null,
    ],
    kevTrue: records.filter((r) => r.kev === true).length,
    kevFalse: records.filter((r) => r.kev === false).length,
    kevUnknown: records.filter((r) => r.kev === null).length,
  };

  [...pairCounts.entries()]
    .filter(([, count]) => count > 1)
    .forEach(([key, count]) =>
      issues.push(
        issue(
          "DUPLICATE_RECORD",
          "INFO",
          `${count} rows describe the same CVE + product; they are merged for ranking and listed once, with all source rows recorded.`,
          { record: key.split("::")[0] ?? null, field: "cve_id+product_name" },
        ),
      ),
    );

  return {
    records,
    headers,
    errors: issues.map(formatIssue),
    validation: summariseIssues(issues),
    summary,
  };
}

/* ------------------------------------------------------------- profiles ---- */

const technologySchema = z.object({
  product: z.string().min(1),
  vendor: z.string().optional().nullable(),
  version: z.union([z.string(), z.number()]).optional().nullable(),
  service: z.string().optional().nullable(),
  exposure: z.string().optional().nullable(),
  importance: z.string().optional().nullable(),
});

const weightsSchema = z.object({
  cvss_weight: z.number().optional(),
  cisa_kev_weight: z.number().optional(),
  first_epss_weight: z.number().optional(),
});

const organizationSchema = z.object({
  org_id: z.string().min(1).optional(),
  profile_id: z.string().min(1).optional(),
  id: z.string().min(1).optional(),
  name: z.string().min(1),
  sector: z.string().optional().nullable(),
  risk_appetite: z.string().optional().nullable(),
  weight_modifiers: weightsSchema.optional(),
  weights: weightsSchema.optional(),
  critical_products: z.array(z.string()).optional(),
  technologies: z.array(z.union([technologySchema, z.string()])).optional(),
});

export const profilesFileSchema = z.object({
  organizations: z.array(organizationSchema).optional(),
  profiles: z.array(organizationSchema).optional(),
});

export interface ProfilesLoadResult {
  profiles: OrganisationProfile[];
  errors: string[];
  validation: ValidationReport;
}

/** Accepts the supplied profiles.json shape, a single organisation, or an array. */
export function loadProfiles(input: unknown): ProfilesLoadResult {
  const issues: ValidationIssue[] = [];
  let rawList: unknown[] = [];

  if (Array.isArray(input)) {
    rawList = input;
  } else if (input && typeof input === "object") {
    const parsed = profilesFileSchema.safeParse(input);
    if (parsed.success) {
      rawList = parsed.data.organizations ?? parsed.data.profiles ?? [];
    }
    if (rawList.length === 0) rawList = [input];
  } else {
    issues.push(
      issue("INVALID_PROFILE", "ERROR", "Profile input is not a JSON object or array.", {}),
    );
  }

  const profiles: OrganisationProfile[] = [];
  rawList.forEach((raw, index) => {
    const parsed = organizationSchema.safeParse(raw);
    if (!parsed.success) {
      issues.push(
        issue(
          "INVALID_PROFILE",
          "ERROR",
          parsed.error.issues
            .map((i) => `${i.path.join(".") || "root"} ${i.message}`)
            .join("; "),
          { record: `organisation #${index + 1}` },
        ),
      );
      return;
    }
    // Unknown fields are reported, never silently ignored, and never scored.
    if (raw && typeof raw === "object") {
      Object.keys(raw as Record<string, unknown>)
        .filter((key) => !KNOWN_PROFILE_FIELDS.includes(key as (typeof KNOWN_PROFILE_FIELDS)[number]))
        .forEach((key) =>
          issues.push(
            issue(
              "UNKNOWN_PROFILE_FIELD",
              "INFO",
              `Field "${key}" is not part of the supported profile schema; it was ignored, not scored.`,
              { record: parsed.data.name, field: key },
            ),
          ),
        );
    }
    const built = buildProfile(parsed.data, raw, index);
    const appetite = (built.riskAppetite ?? "").toLowerCase().replace(/[-_]+/g, " ").trim();
    if (appetite && !KNOWN_RISK_APPETITES.includes(appetite as (typeof KNOWN_RISK_APPETITES)[number]))
      issues.push(
        issue(
          "UNKNOWN_RISK_APPETITE",
          "WARNING",
          `Risk appetite "${built.riskAppetite}" is not a configured category; the documented default penalty factor applies.`,
          { record: built.name, field: "risk_appetite" },
        ),
      );
    if (built.technologies.length === 0)
      issues.push(
        issue("EMPTY_PROFILE", "ERROR", "Profile lists no products, so nothing can be matched.", {
          record: built.name,
        }),
      );
    profiles.push(built);
  });

  return { profiles, errors: issues.map(formatIssue), validation: summariseIssues(issues) };
}

function buildProfile(
  data: z.infer<typeof organizationSchema>,
  raw: unknown,
  index: number,
): OrganisationProfile {
  const notes: string[] = [];
  const suppliedWeights = data.weight_modifiers ?? data.weights;
  const weightsSupplied =
    !!suppliedWeights &&
    [
      suppliedWeights.cvss_weight,
      suppliedWeights.cisa_kev_weight,
      suppliedWeights.first_epss_weight,
    ].some((w) => typeof w === "number");

  let weights = { ...SCORING_CONFIG.defaultWeights };
  if (weightsSupplied && suppliedWeights) {
    weights = {
      cvss: suppliedWeights.cvss_weight ?? 0,
      kev: suppliedWeights.cisa_kev_weight ?? 0,
      epss: suppliedWeights.first_epss_weight ?? 0,
    };
    const sum = weights.cvss + weights.kev + weights.epss;
    if (sum <= 0) {
      notes.push("Supplied weights sum to zero; equal default weights were used instead.");
      weights = { ...SCORING_CONFIG.defaultWeights };
    } else if (Math.abs(sum - 1) > 0.001) {
      notes.push(`Supplied weights sum to ${sum.toFixed(3)}; normalised to 1.0 for comparability.`);
      weights = { cvss: weights.cvss / sum, kev: weights.kev / sum, epss: weights.epss / sum };
    }
  } else {
    notes.push("No weight_modifiers supplied; equal-weight defaults applied (documented fallback).");
  }

  const technologies: OrgTechnology[] = [];

  const notSupplied = (field: string) =>
    fieldState<string>(null, "NOT_SUPPLIED", `organisation profile: ${field}`);

  (data.critical_products ?? []).forEach((product) => {
    const normalized = normalizeProduct(product);
    if (!normalized || technologies.some((t) => t.productNormalized === normalized)) return;
    technologies.push({
      product: canonicalizeText(product),
      productNormalized: normalized,
      vendor: notSupplied("critical_products (no vendor field)"),
      version: notSupplied("critical_products (no version field)"),
      service: notSupplied("critical_products (no service field)"),
      exposure: notSupplied("critical_products (no exposure field)"),
      // Inferred, never presented as an explicit profile statement.
      importance: fieldState(
        "critical",
        "INFERRED",
        "organisation profile: critical_products",
        "product is listed in critical_products",
      ),
      sourceField: "critical_products",
    });
  });

  (data.technologies ?? []).forEach((entry) => {
    const tech = typeof entry === "string" ? { product: entry } : entry;
    const normalized = normalizeProduct(tech.product);
    if (!normalized) return;
    const existing = technologies.find((t) => t.productNormalized === normalized);

    const supplied = (raw: unknown, field: string, transform = canonicalizeText) => {
      const value = canonicalizeText(raw) ? transform(raw) : "";
      return value
        ? fieldState(value, "AVAILABLE" as const, `organisation profile: technologies.${field}`)
        : notSupplied(`technologies.${field}`);
    };

    const version = (() => {
      const raw = "version" in tech ? normalizeVersion(tech.version) : null;
      return raw
        ? fieldState(raw, "AVAILABLE" as const, "organisation profile: technologies.version")
        : notSupplied("technologies.version");
    })();

    const importance = (() => {
      const raw = "importance" in tech && tech.importance ? normalizeEnumValue(tech.importance) : "";
      if (raw)
        return fieldState(raw, "AVAILABLE" as const, "organisation profile: technologies.importance");
      return existing ? existing.importance : notSupplied("technologies.importance");
    })();

    const built: OrgTechnology = {
      product: canonicalizeText(tech.product),
      productNormalized: normalized,
      vendor: supplied("vendor" in tech ? tech.vendor : null, "vendor"),
      version,
      service: supplied("service" in tech ? tech.service : null, "service"),
      exposure: supplied("exposure" in tech ? tech.exposure : null, "exposure", normalizeEnumValue),
      importance,
      sourceField: existing ? `${existing.sourceField}+technologies` : "technologies",
    };
    if (existing) Object.assign(existing, built);
    else technologies.push(built);
  });

  if (technologies.length === 0) {
    notes.push(
      "Profile lists no products or technologies; no vulnerability can be matched to this organisation.",
    );
  }

  return {
    orgId: data.org_id ?? data.profile_id ?? data.id ?? `ORG-${index + 1}`,
    name: canonicalizeText(data.name),
    sector: data.sector ? canonicalizeText(data.sector) : null,
    riskAppetite: data.risk_appetite ? canonicalizeText(data.risk_appetite) : null,
    weights,
    weightsSupplied,
    technologies,
    original: raw,
    validationNotes: notes,
  };
}
