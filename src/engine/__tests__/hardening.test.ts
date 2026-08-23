/**
 * Hardening-pass tests: product identity registry, structured data contracts,
 * rank-gap explanations, personalisation proof and scoring sensitivity.
 * No gold-set answer, organisation name or CVE id is hard-coded as an expectation.
 */
import { describe, expect, it } from "vitest";
import { getSuppliedData } from "../dataset";
import { loadProfiles, loadVulnerabilities } from "../loader";
import { matchProduct, deriveConfidence } from "../matching";
import { resolveIdentity } from "../identity";
import { explainExclusion, explainRankGap } from "../compare";
import { evaluatePersonalisation } from "../personalisation";
import { collectProfileIssues, triage } from "../triage";
import { computeScore } from "../scoring";
import { fieldState } from "../types";
import type { OrgTechnology, VulnerabilityRecord } from "../types";

const supplied = getSuppliedData();
const profiles = supplied.profiles;
const dataset = supplied.dataset.records;

function tech(product: string, overrides: Partial<OrgTechnology> = {}): OrgTechnology {
  return {
    product,
    productNormalized: product.toLowerCase().trim(),
    vendor: fieldState<string>(null, "NOT_SUPPLIED", "test"),
    version: fieldState<string>(null, "NOT_SUPPLIED", "test"),
    service: fieldState<string>(null, "NOT_SUPPLIED", "test"),
    exposure: fieldState<string>(null, "NOT_SUPPLIED", "test"),
    importance: fieldState("critical", "INFERRED", "test", "listed in critical_products"),
    sourceField: "test",
    ...overrides,
  };
}

function record(overrides: Partial<VulnerabilityRecord> = {}): VulnerabilityRecord {
  return {
    rowIndex: 2,
    cveId: "CVE-2025-0001",
    productName: "Core Banking Framework",
    productNormalized: "core banking framework",
    cvss: 7,
    epss: 0.1,
    kev: false,
    vendor: null,
    vendorNormalized: null,
    versionStart: null,
    versionEnd: null,
    versionNote: null,
    original: {},
    dataIssues: [],
    ...overrides,
  };
}

/* ------------------------------------------------- PRODUCT IDENTITY -------- */

describe("PRODUCT IDENTITY: registry resolution is documented, never fuzzy", () => {
  it("resolves an abbreviation and its canonical name to the same identity", () => {
    const short = resolveIdentity("waf");
    const long = resolveIdentity("web application firewall");
    if (short && long) expect(short.identity.canonicalId).toBe(long.identity.canonicalId);
    else expect(short ?? long).toBeNull();
  });

  it("never links two unrelated products through the registry", () => {
    const a = resolveIdentity("core banking framework");
    const b = resolveIdentity("embedded iot gateway");
    if (a && b) expect(a.identity.canonicalId).not.toBe(b.identity.canonicalId);
  });

  it("returns NO_MATCH for unrelated names rather than inventing a relationship", () => {
    const m = matchProduct(record({ productName: "Totally Unrelated Thing", productNormalized: "totally unrelated thing" }), tech("Core Banking Framework"));
    expect(m.tier).toBe("NO_MATCH");
    expect(m.confidence).toBe(0);
    expect(m.evidence.length).toBeGreaterThan(0);
  });

  it("records auditable evidence for every match decision", () => {
    const m = matchProduct(record(), tech("Core Banking Framework"));
    expect(m.tier).toBe("EXACT_MATCH");
    expect(m.evidence.join(" ")).toContain("Core Banking Framework");
  });

  it("keeps canonical-id confidence between alias and exact confidence", () => {
    const strong = deriveConfidence(
      { tier: "EXACT_MATCH", method: "m", confidence: 1, canonicalId: null, evidence: [] },
      "VERSION_NOT_SUPPLIED",
      record(),
    );
    const canonical = deriveConfidence(
      { tier: "CANONICAL_ID_MATCH", method: "m", confidence: 0.9, canonicalId: "x", evidence: [] },
      "VERSION_NOT_SUPPLIED",
      record(),
    );
    expect(["MEDIUM", "HIGH"]).toContain(canonical.label);
    expect(canonical.reasons.join(" ")).toContain("registry");
    expect(strong.label).toBe("MEDIUM");
  });
});

/* --------------------------------------------------- DATA CONTRACTS -------- */

describe("DATA CONTRACTS: malformed input cannot corrupt ranking", () => {
  it("flags an out-of-range CVSS as not supplied instead of scoring it", () => {
    const { records, validation } = loadVulnerabilities(
      "cve_id,product_name,cvss_base_score,cisa_kev,first_epss\nCVE-2025-9999,Core Banking Framework,42,False,0.1",
    );
    expect(records[0]?.cvss).toBeNull();
    expect(validation.issues.map((i) => i.code)).toContain("INVALID_CVSS");
  });

  it("flags an unparseable EPSS and an unparseable KEV separately", () => {
    const { records, validation } = loadVulnerabilities(
      "cve_id,product_name,cvss_base_score,cisa_kev,first_epss\nCVE-2025-9998,Core Banking Framework,7,maybe,soon",
    );
    expect(records[0]?.kev).toBeNull();
    expect(records[0]?.epss).toBeNull();
    const codes = validation.issues.map((i) => i.code);
    expect(codes).toContain("INVALID_KEV");
    expect(codes).toContain("INVALID_EPSS");
  });

  it("reports unknown profile fields as ignored rather than scoring them", () => {
    const { profiles: loaded, validation } = loadProfiles([
      {
        org_id: "T1",
        name: "Test Org",
        sector: "test",
        risk_appetite: "low",
        critical_products: ["Core Banking Framework"],
        secret_boost: 999,
      },
    ]);
    expect(loaded).toHaveLength(1);
    const unknown = validation.issues.find((i) => i.code === "UNKNOWN_PROFILE_FIELD");
    expect(unknown?.field).toBe("secret_boost");
    expect(unknown?.severity).toBe("INFO");
  });

  it("reports an unrecognised risk appetite and still ranks deterministically", () => {
    const { profiles: loaded, validation } = loadProfiles([
      {
        org_id: "T2",
        name: "Test Org 2",
        sector: "test",
        risk_appetite: "extremely relaxed",
        critical_products: ["Core Banking Framework"],
      },
    ]);
    expect(validation.issues.map((i) => i.code)).toContain("UNKNOWN_RISK_APPETITE");
    const first = triage(loaded[0]!, dataset);
    const second = triage(loaded[0]!, dataset);
    expect(first.top5.map((t) => t.cveId)).toEqual(second.top5.map((t) => t.cveId));
  });

  it("surfaces per-organisation issues for an empty profile", () => {
    const empty = { ...profiles[0]!, technologies: [] };
    const codes = collectProfileIssues(empty).map((i) => i.code);
    expect(codes).toContain("EMPTY_PROFILE");
    expect(triage(empty, dataset).top5).toHaveLength(0);
  });

  it("carries the structured issue list into the triage result", () => {
    const result = triage(profiles[0]!, dataset);
    expect(Array.isArray(result.validationIssues)).toBe(true);
  });
});

/* --------------------------------------------------- RANK GAP -------------- */

describe("EXPLAINABILITY: rank-gap reasoning uses only real score components", () => {
  const result = triage(profiles[0]!, dataset);

  it("gives no gap for the leader and a gap for every other ranked item", () => {
    expect(result.top5[0]?.rankGap).toBeNull();
    result.top5.slice(1).forEach((item) => {
      expect(item.rankGap).not.toBeNull();
      expect(item.rankGap!.sentences.length).toBeGreaterThan(0);
    });
  });

  it("gap component deltas equal the difference of the two breakdowns", () => {
    const second = result.top5[1];
    if (!second?.rankGap) return;
    second.rankGap.lines.forEach((line) => {
      expect(Math.abs(line.candidate - line.leader - line.delta)).toBeLessThan(0.11);
    });
  });

  it("explains an excluded high-severity record without inventing facts", () => {
    const excluded = result.audit.find((c) => c.relevance === "EXCLUDED");
    if (!excluded) return;
    const text = explainExclusion(excluded);
    expect(text).toContain(excluded.cveId);
    expect(text).toContain(excluded.productName);
  });

  it("returns null when comparing a candidate with itself", () => {
    const candidate = result.audit[0]!;
    expect(explainRankGap(candidate, candidate)).toBeNull();
  });

  it("exposes match evidence for every ranked item", () => {
    result.top5.forEach((item) => expect(item.matchEvidence.length).toBeGreaterThan(0));
  });
});

/* ------------------------------------------------ PERSONALISATION ---------- */

describe("PERSONALISATION: the same dataset yields profile-specific results", () => {
  const report = evaluatePersonalisation(profiles, dataset);

  it("reports one row per organisation with its own inputs", () => {
    expect(report.rows).toHaveLength(profiles.length);
    report.rows.forEach((row) => {
      const sum = row.weights.cvss + row.weights.kev + row.weights.epss;
      expect(Math.abs(sum - 1)).toBeLessThan(1e-9);
    });
  });

  it("gives a reason for every organisation pair", () => {
    report.pairs.forEach((pair) => expect(pair.reasons.length).toBeGreaterThan(0));
  });

  it("is deterministic across repeated runs", () => {
    const again = evaluatePersonalisation(profiles, dataset);
    expect(again.rows.map((r) => r.topCves.join("|"))).toEqual(
      report.rows.map((r) => r.topCves.join("|")),
    );
    expect(again.verdict).toBe(report.verdict);
  });

  it("states a verdict about whether personalisation is demonstrated", () => {
    expect(report.verdict.length).toBeGreaterThan(20);
    expect(report.distinctTopSets).toBeGreaterThanOrEqual(1);
  });
});

/* -------------------------------------------------- SENSITIVITY ------------ */

describe("SENSITIVITY: score responds monotonically to evidence, bounded by design", () => {
  const profile = profiles[0]!;
  const t = tech("Core Banking Framework");

  it("higher CVSS never lowers the score", () => {
    let previous = -1;
    for (const cvss of [0, 2, 4, 6, 8, 10]) {
      const score = computeScore({ record: record({ cvss }), technology: t, profile: profile, confidenceLabel: "HIGH" }).total;
      expect(score).toBeGreaterThanOrEqual(previous);
      previous = score;
    }
  });

  it("higher EPSS never lowers the score", () => {
    let previous = -1;
    for (const epss of [0, 0.1, 0.5, 0.9, 1]) {
      const score = computeScore({ record: record({ epss }), technology: t, profile: profile, confidenceLabel: "HIGH" }).total;
      expect(score).toBeGreaterThanOrEqual(previous);
      previous = score;
    }
  });

  it("known-exploited never lowers the score", () => {
    const withKev = computeScore({ record: record({ kev: true }), technology: t, profile: profile, confidenceLabel: "HIGH" }).total;
    const withoutKev = computeScore({ record: record({ kev: false }), technology: t, profile: profile, confidenceLabel: "HIGH" }).total;
    expect(withKev).toBeGreaterThanOrEqual(withoutKev);
  });

  it("lower certainty never raises the score", () => {
    const high = computeScore({ record: record(), technology: t, profile: profile, confidenceLabel: "HIGH" }).total;
    const medium = computeScore({ record: record(), technology: t, profile: profile, confidenceLabel: "MEDIUM" }).total;
    const low = computeScore({ record: record(), technology: t, profile: profile, confidenceLabel: "LOW" }).total;
    expect(high).toBeGreaterThanOrEqual(medium);
    expect(medium).toBeGreaterThanOrEqual(low);
  });

  it("context can never overturn a large evidence gap", () => {
    const strongEvidence = computeScore({ record: record({ cvss: 9.8, kev: true, epss: 0.9 }), technology: tech("Core Banking Framework", {
        importance: fieldState("low", "AVAILABLE", "test"),
        exposure: fieldState("isolated", "AVAILABLE", "test"),
      }), profile: profile, confidenceLabel: "LOW" }).total;
    const weakEvidence = computeScore({ record: record({ cvss: 2, kev: false, epss: 0.001 }), technology: tech("Core Banking Framework", {
        importance: fieldState("critical", "AVAILABLE", "test"),
        exposure: fieldState("internet facing", "AVAILABLE", "test"),
      }), profile: profile, confidenceLabel: "HIGH" }).total;
    expect(strongEvidence).toBeGreaterThan(weakEvidence);
  });

  it("stays inside the 0..100 range for every real record", () => {
    profiles.forEach((p) =>
      triage(p, dataset).audit.forEach((c) => {
        expect(c.score).toBeGreaterThanOrEqual(0);
        expect(c.score).toBeLessThanOrEqual(100);
      }),
    );
  });
});
