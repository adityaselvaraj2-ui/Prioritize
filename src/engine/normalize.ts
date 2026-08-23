/**
 * Conservative normalisation helpers. Original values are always preserved by
 * the callers; these functions only produce a comparison representation.
 */

export function canonicalizeText(value: unknown): string {
  if (value === null || value === undefined) return "";
  return String(value)
    .replace(/\s+/g, " ")
    .trim();
}

/** Lower-case, collapse separators, strip punctuation used in product names. */
function comparisonForm(value: unknown): string {
  return canonicalizeText(value)
    .toLowerCase()
    .replace(/[_\-/]+/g, " ")
    .replace(/[^a-z0-9. ]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

export function normalizeVendor(value: unknown): string {
  return comparisonForm(value);
}

export function normalizeProduct(value: unknown): string {
  return comparisonForm(value);
}

/** Tokens used for controlled (never fuzzy) subset comparison. */
export function productTokens(value: unknown): string[] {
  return normalizeProduct(value).split(" ").filter(Boolean);
}

export function normalizeVersion(value: unknown): string | null {
  const text = canonicalizeText(value);
  if (!text) return null;
  const cleaned = text.replace(/^[vV]/, "").trim();
  return cleaned || null;
}

/** Parse a semver-ish version into numeric parts, or null when unsafe. */
export function parseVersionParts(value: unknown): number[] | null {
  const normalized = normalizeVersion(value);
  if (!normalized) return null;
  if (!/^\d+(\.\d+)*$/.test(normalized)) return null; // unknown syntax -> unsafe
  return normalized.split(".").map((part) => Number(part));
}

/** -1 | 0 | 1, or null when the two versions cannot be safely compared. */
export function compareVersions(a: unknown, b: unknown): number | null {
  const left = parseVersionParts(a);
  const right = parseVersionParts(b);
  if (!left || !right) return null;
  const len = Math.max(left.length, right.length);
  for (let i = 0; i < len; i += 1) {
    const l = left[i] ?? 0;
    const r = right[i] ?? 0;
    if (l !== r) return l < r ? -1 : 1;
  }
  return 0;
}

/** Boolean parsing for true/false/TRUE/FALSE/1/0/yes/no. Unknown -> null. */
export function parseBooleanCell(value: unknown): boolean | null {
  const text = canonicalizeText(value).toLowerCase();
  if (!text) return null;
  if (["true", "t", "1", "yes", "y"].includes(text)) return true;
  if (["false", "f", "0", "no", "n"].includes(text)) return false;
  return null;
}

/** Numeric parsing with range guard. Invalid/missing -> null (never guessed). */
export function parseNumberCell(
  value: unknown,
  opts: { min?: number; max?: number } = {},
): number | null {
  const text = canonicalizeText(value);
  if (!text) return null;
  const num = Number(text);
  if (!Number.isFinite(num)) return null;
  if (opts.min !== undefined && num < opts.min) return null;
  if (opts.max !== undefined && num > opts.max) return null;
  return num;
}

export function normalizeEnumValue(value: unknown, fallback = "unknown"): string {
  const text = comparisonForm(value);
  return text || fallback;
}
