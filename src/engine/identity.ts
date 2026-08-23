/**
 * Product Identity Registry.
 *
 * A maintainable, auditable list of product identities. Each entry records the
 * canonical product, its vendor (when known), documented aliases,
 * abbreviations, external identifiers and the REASON the relationship is
 * defensible. Nothing here is inferred at runtime and no fuzzy string distance
 * is ever used: an identity relationship exists only because a human recorded
 * it with a reason.
 *
 * The registry is optional data. When neither side of a comparison resolves to
 * an identity, matching falls back to the conservative tiers in matching.ts.
 */
import { normalizeProduct, normalizeVendor } from "./normalize";

export interface ProductIdentity {
  /** Stable internal identifier, used for CANONICAL_ID_MATCH. */
  canonicalId: string;
  /** Human-readable canonical product name. */
  canonicalProduct: string;
  /** Vendor when the registry can state one; never guessed. */
  vendor: string | null;
  /** Full alternative product names. */
  aliases: string[];
  /** Short forms / acronyms. */
  abbreviations: string[];
  /** External identifiers (e.g. CPE product tokens) when supplied. */
  identifiers: string[];
  /** Why these names are treated as the same product. Mandatory. */
  reason: string;
}

export const PRODUCT_IDENTITY_REGISTRY: readonly ProductIdentity[] = [
  {
    canonicalId: "IDENTITY_PROVIDER_SAAS",
    canonicalProduct: "Identity Provider SaaS",
    vendor: null,
    aliases: ["Identity Provider", "Identity Provider Service", "Hosted Identity Provider"],
    abbreviations: ["IdP", "IDP SaaS"],
    identifiers: ["identity_provider_saas"],
    reason:
      "Dataset and profiles refer to the same hosted identity service using the long name and the standard IdP abbreviation.",
  },
  {
    canonicalId: "CORE_BANKING_FRAMEWORK",
    canonicalProduct: "Core Banking Framework",
    vendor: null,
    aliases: ["Core Banking", "Core Banking Platform"],
    abbreviations: ["CBF"],
    identifiers: ["core_banking_framework"],
    reason:
      "The shortened form 'Core Banking' is used interchangeably with the full framework name in the supplied files.",
  },
  {
    canonicalId: "WEB_APPLICATION_FIREWALL",
    canonicalProduct: "Web Application Firewall",
    vendor: null,
    aliases: ["Application Firewall"],
    abbreviations: ["WAF"],
    identifiers: ["web_application_firewall"],
    reason: "WAF is the industry-standard abbreviation for a web application firewall.",
  },
  {
    canonicalId: "CLOUD_DATABASE_ENGINE",
    canonicalProduct: "Cloud Database Engine",
    vendor: null,
    aliases: ["Cloud Database", "Managed Cloud Database"],
    abbreviations: [],
    identifiers: ["cloud_database_engine"],
    reason: "'Cloud Database' is the truncated form of the same managed database engine.",
  },
  {
    canonicalId: "EMBEDDED_IOT_GATEWAY",
    canonicalProduct: "Embedded IoT Gateway",
    vendor: null,
    aliases: ["IoT Gateway", "Embedded Gateway"],
    abbreviations: [],
    identifiers: ["embedded_iot_gateway"],
    reason: "The dataset and profiles drop the 'Embedded' qualifier for the same gateway product.",
  },
  {
    canonicalId: "ENTERPRISE_ROUTER_OS",
    canonicalProduct: "Enterprise Router OS",
    vendor: null,
    aliases: ["Router OS", "Router Operating System"],
    abbreviations: [],
    identifiers: ["enterprise_router_os"],
    reason: "'Router OS' is the shortened form of the same network operating system.",
  },
] as const;

export type IdentityMatchRoute =
  | "canonical_product"
  | "documented_alias"
  | "abbreviation"
  | "identifier";

export interface IdentityResolution {
  identity: ProductIdentity;
  /** How the supplied name reached the identity (kept as match evidence). */
  route: IdentityMatchRoute;
  /** The exact registry string that matched, for traceability. */
  matchedOn: string;
}

/** normalised name -> resolution. Built once, deterministically. */
const INDEX: Map<string, IdentityResolution> = (() => {
  const index = new Map<string, IdentityResolution>();
  const add = (raw: string, identity: ProductIdentity, route: IdentityMatchRoute) => {
    const key = normalizeProduct(raw);
    if (!key || index.has(key)) return;
    index.set(key, { identity, route, matchedOn: raw });
  };
  for (const identity of PRODUCT_IDENTITY_REGISTRY) {
    add(identity.canonicalProduct, identity, "canonical_product");
    identity.aliases.forEach((alias) => add(alias, identity, "documented_alias"));
    identity.abbreviations.forEach((abbr) => add(abbr, identity, "abbreviation"));
    identity.identifiers.forEach((id) => add(id.replace(/_/g, " "), identity, "identifier"));
  }
  return index;
})();

/** Resolve a product name to a registered identity, or null when unregistered. */
export function resolveIdentity(productName: unknown): IdentityResolution | null {
  return INDEX.get(normalizeProduct(productName)) ?? null;
}

/**
 * Vendor agreement between a registry identity and a supplied vendor.
 * Returns null when either side does not state a vendor (never assumed).
 */
export function identityVendorAgrees(
  identity: ProductIdentity,
  vendor: unknown,
): boolean | null {
  const supplied = normalizeVendor(vendor);
  if (!identity.vendor || !supplied) return null;
  return normalizeVendor(identity.vendor) === supplied;
}

/** Registry size/coverage, surfaced in the UI so the list stays auditable. */
export function registrySummary() {
  return {
    identities: PRODUCT_IDENTITY_REGISTRY.length,
    indexedNames: INDEX.size,
  };
}
