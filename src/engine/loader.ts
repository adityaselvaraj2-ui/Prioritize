/**
 * Ingestion layer: safe CSV/JSON loading, schema validation, dataset profiling.
 * Original cell values are preserved on every record for traceability.
 */
import { z } from "zod";
import type {
  OrgTechnology,
  OrganisationProfile,
  VulnerabilityRecord,
} from "./types";
import { SCORING_CONFIG } from "./config";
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
  errors: string[];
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
  const errors: string[] = [];
  for (const required of REQUIRED_VULN_COLUMNS) {
    if (!headers.includes(required)) errors.push(`Missing required column: ${required}`);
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
    if (malformed) dataIssues.push("Row column count did not match the header.");

    // Never silently discard: a record is only rejected if it has no identity.
    if (!cveId || !productName) {
      errors.push(
        `Row ${index + 2} skipped: missing ${!cveId ? "cve_id" : "product_name"} (record has no identity).`,
      );
      return;
    }

    const rawCvss = cell(row, "cvss_base_score") || cell(row, "cvss_score");
    const cvss = parseNumberCell(rawCvss, { min: 0, max: 10 });
    if (cvss === null && canonicalizeText(rawCvss))
      dataIssues.push("CVSS value could not be interpreted; treated as not supplied.");
    const rawEpss = cell(row, "first_epss") || cell(row, "epss_score");
    const epss = parseNumberCell(rawEpss, { min: 0, max: 1 });
    if (epss === null && canonicalizeText(rawEpss))
      dataIssues.push("EPSS value could not be interpreted; treated as not supplied.");
    const rawKev = cell(row, "cisa_kev") || cell(row, "in_kev");
    const kev = parseBooleanCell(rawKev);
    if (kev === null && canonicalizeText(rawKev))
      dataIssues.push("KEV value could not be interpreted; treated as not supplied.");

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

  return { records, headers, errors, summary };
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
}

/** Accepts the supplied profiles.json shape, a single organisation, or an array. */
export function loadProfiles(input: unknown): ProfilesLoadResult {
  const errors: string[] = [];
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
    errors.push("Profile input is not a JSON object or array.");
  }

  const profiles: OrganisationProfile[] = [];
  rawList.forEach((raw, index) => {
    const parsed = organizationSchema.safeParse(raw);
    if (!parsed.success) {
      errors.push(
        `Organisation #${index + 1} failed validation: ${parsed.error.issues
          .map((i) => `${i.path.join(".") || "root"} ${i.message}`)
          .join("; ")}`,
      );
      return;
    }
    profiles.push(buildProfile(parsed.data, raw, index));
  });

  return { profiles, errors };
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
  const seen = new Set<string>();

  (data.critical_products ?? []).forEach((product) => {
    const normalized = normalizeProduct(product);
    if (!normalized || seen.has(normalized)) return;
    seen.add(normalized);
    technologies.push({
      product: canonicalizeText(product),
      productNormalized: normalized,
      vendor: null,
      version: null,
      exposure: "unknown",
      importance: "critical", // structural: the profile lists it as a critical product
      sourceField: "critical_products",
    });
  });

  (data.technologies ?? []).forEach((entry) => {
    const tech = typeof entry === "string" ? { product: entry } : entry;
    const normalized = normalizeProduct(tech.product);
    if (!normalized) return;
    const existing = technologies.find((t) => t.productNormalized === normalized);
    const built: OrgTechnology = {
      product: canonicalizeText(tech.product),
      productNormalized: normalized,
      vendor: "vendor" in tech && tech.vendor ? canonicalizeText(tech.vendor) : null,
      version: "version" in tech ? normalizeVersion(tech.version) : null,
      service: "service" in tech && tech.service ? canonicalizeText(tech.service) : null,
      exposure: normalizeEnumValue("exposure" in tech ? tech.exposure : null),
      importance: normalizeEnumValue(
        "importance" in tech && tech.importance ? tech.importance : existing?.importance ?? null,
      ),
      sourceField: "technologies",
    };
    if (existing) {
      Object.assign(existing, {
        ...built,
        importance: built.importance === "unknown" ? existing.importance : built.importance,
        sourceField: `${existing.sourceField}+technologies`,
      });
    } else {
      seen.add(normalized);
      technologies.push(built);
    }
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
