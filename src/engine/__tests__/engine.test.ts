import { describe, expect, it } from "vitest";
import { loadProfiles, loadVulnerabilities, parseCsv } from "../loader";
import { deriveConfidence, evaluateVersion, matchProduct, matchVendor } from "../matching";
import { compareCandidates, dedupe, triage } from "../triage";
import { appetiteFactor, computeScore, priorityLabel } from "../scoring";
import { evaluateGoldSet, matchProfileToColumn, runNegativeTest } from "../evaluation";
import { getSuppliedData, parseProfileInput } from "../dataset";
import { goldSetCsv } from "@/data";
import { fieldState } from "../types";
import type { MatchTier, OrgTechnology, VulnerabilityRecord } from "../types";

const supplied = getSuppliedData();
const profiles = supplied.profiles;
const dataset = supplied.dataset.records;

function tech(overrides: Partial<OrgTechnology> = {}): OrgTechnology {
  return {
    product: "Core Banking Framework",
    productNormalized: "core banking framework",
    vendor: fieldState<string>(null, "NOT_SUPPLIED", "test"),
    version: fieldState<string>(null, "NOT_SUPPLIED", "test"),
    service: fieldState<string>(null, "NOT_SUPPLIED", "test"),
    exposure: fieldState<string>(null, "NOT_SUPPLIED", "test"),
    importance: fieldState("critical", "INFERRED", "test", "listed in critical_products"),
    sourceField: "test",
    ...overrides,
  };
}

const available = (value: string) => fieldState(value, "AVAILABLE" as const, "test");

function record(overrides: Partial<VulnerabilityRecord> = {}): VulnerabilityRecord {
  return {
    rowIndex: 2,
    cveId: "CVE-2025-0001",
    productName: "Core Banking Framework",
    productNormalized: "core banking framework",
    cvss: 7,
    epss: 0.1,
    kev: false,
    original: {},
    dataIssues: [],
    ...overrides,
  };
}

function profileOf(name: string) {
  const found = profiles.find((p) => p.name === name);
  if (!found) throw new Error(`profile ${name} missing`);
  return found;
}

/* ------------------------------------------------------------------- DATA -- */

describe("DATA: loading and validation", () => {
  it("loads the supplied dataset and profiles", () => {
    expect(dataset.length).toBe(540);
    expect(profiles.length).toBe(3);
    expect(supplied.dataset.errors).toEqual([]);
    expect(supplied.profileErrors).toEqual([]);
  });

  it("reports missing required columns instead of guessing", () => {
    const { errors, validation } = loadVulnerabilities("foo,bar\n1,2");
    expect(errors.join(" ")).toContain("cve_id");
    expect(validation.issues.map((i) => i.code)).toContain("MISSING_REQUIRED_COLUMN");
    expect(validation.errorCount).toBeGreaterThan(0);
  });

  it("rejects malformed JSON with a clear message", () => {
    const parsed = parseProfileInput("{not json");
    expect(parsed.parseError).toContain("Invalid JSON");
    expect(parsed.profiles).toHaveLength(0);
  });

  it("treats invalid numbers and booleans as not supplied", () => {
    const { records } = loadVulnerabilities(
      "cve_id,product_name,cvss_base_score,cisa_kev,first_epss\nCVE-9,Core Banking Framework,abc,maybe,xyz",
    );
    expect(records[0]!.cvss).toBeNull();
    expect(records[0]!.kev).toBeNull();
    expect(records[0]!.epss).toBeNull();
    expect(records[0]!.dataIssues.length).toBe(3);
  });

  it("flags malformed CSV rows instead of crashing", () => {
    const { records, summary } = loadVulnerabilities(
      "cve_id,product_name,cvss_base_score,cisa_kev,first_epss\nCVE-1,Core Banking Framework,7\nCVE-2,Cloud Database Engine,8,False,0.2",
    );
    expect(records).toHaveLength(2);
    expect(summary.malformedRows).toBe(1);
  });

  it("skips rows with no identity and reports why", () => {
    const { records, validation } = loadVulnerabilities(
      "cve_id,product_name,cvss_base_score,cisa_kev,first_epss\n,Core Banking Framework,7,False,0.1",
    );
    expect(records).toHaveLength(0);
    const identity = validation.issues.find((i) => i.code === "MISSING_IDENTITY");
    expect(identity?.field).toBe("cve_id");
    expect(identity?.record).toBe("row 2");
  });

  it("parses quoted CSV cells", () => {
    const { rows } = parseCsv('a,b\n"x,1",y');
    expect(rows[0]!["a"]).toBe("x,1");
  });

  it("never invents exposure or version for the supplied profiles", () => {
    profiles.forEach((p) =>
      p.technologies.forEach((t) => {
        expect(t.exposure.status).toBe("NOT_SUPPLIED");
        expect(t.version.status).toBe("NOT_SUPPLIED");
      }),
    );
  });

  it("marks importance derived from critical_products as INFERRED with a reason", () => {
    const t = profileOf("Global Retail Bank").technologies[0]!;
    expect(t.importance.status).toBe("INFERRED");
    expect(t.importance.value).toBe("critical");
    expect(t.importance.reason).toContain("critical_products");
  });

  it("reads exposure, version and importance when an unseen profile supplies them", () => {
    const { profiles: loaded } = loadProfiles([
      {
        name: "Unseen",
        technologies: [
          { product: "Cloud Database Engine", exposure: "internet-facing", version: "2.1", importance: "high" },
        ],
      },
    ]);
    const t = loaded[0]!.technologies[0]!;
    expect(t.exposure).toMatchObject({ value: "internet facing", status: "AVAILABLE" });
    expect(t.version).toMatchObject({ value: "2.1", status: "AVAILABLE" });
    expect(t.importance).toMatchObject({ value: "high", status: "AVAILABLE" });
  });
});

/* --------------------------------------------------------------- MATCHING -- */

describe("MATCHING: explicit tiers", () => {
  it("exact normalised product is EXACT_MATCH with confidence 1", () => {
    const m = matchProduct(record(), tech());
    expect(m.tier).toBe("EXACT_MATCH");
    expect(m.confidence).toBe(1);
  });

  it("case and whitespace differences still match exactly", () => {
    const { records } = loadVulnerabilities(
      "cve_id,product_name,cvss_base_score,cisa_kev,first_epss\nCVE-1,  CORE   Banking Framework  ,7,TRUE,0.5",
    );
    expect(records[0]!.productNormalized).toBe("core banking framework");
    expect(matchProduct(records[0]!, tech()).tier).toBe("EXACT_MATCH");
  });

  it("documented alias is a lower-confidence tier, never exact", () => {
    const m = matchProduct(record(), tech({ product: "Core Banking", productNormalized: "core banking" }));
    expect(m.tier).toBe("DOCUMENTED_ALIAS");
    expect(m.confidence).toBeLessThan(1);
  });

  it("token relationship is only UNCERTAIN_MATCH", () => {
    const m = matchProduct(
      record({ productName: "Cloud Database Engine Pro", productNormalized: "cloud database engine pro" }),
      tech({ product: "Database Engine", productNormalized: "database engine" }),
    );
    expect(m.tier).toBe("UNCERTAIN_MATCH");
    expect(m.confidence).toBeLessThan(0.85);
  });

  it("unrelated products are NO_MATCH", () => {
    expect(
      matchProduct(
        record({ productName: "Enterprise Router OS", productNormalized: "enterprise router os" }),
        tech(),
      ).tier,
    ).toBe("NO_MATCH");
  });

  it("vendor is only compared when both sides supply one", () => {
    expect(matchVendor(record(), tech())).toBe("vendor_not_supplied");
    expect(
      matchVendor(record({ vendorNormalized: "acme" }), tech({ vendor: available("Acme") })),
    ).toBe("vendor_match");
    expect(
      matchVendor(record({ vendorNormalized: "acme" }), tech({ vendor: available("Globex") })),
    ).toBe("vendor_conflict");
  });

  it("a vendor conflict removes the candidate from scope", () => {
    const p = { ...profileOf("Global Retail Bank"), technologies: [tech({ vendor: available("Globex") })] };
    const result = triage(p, [record({ vendor: "Acme", vendorNormalized: "acme" })]);
    expect(result.summary.matched).toBe(0);
    expect(result.excluded).toHaveLength(1);
  });

  it("uncertain matches are routed to needs-verification, not confirmed", () => {
    const p = {
      ...profileOf("Global Retail Bank"),
      technologies: [tech({ product: "Database Engine", productNormalized: "database engine" })],
    };
    const result = triage(p, [
      record({ productName: "Cloud Database Engine Pro", productNormalized: "cloud database engine pro" }),
    ]);
    expect(result.audit[0]!.relevance).toBe("NEEDS_VERIFICATION");
    expect(result.audit[0]!.confidenceLabel).toBe("LOW");
  });
});

/* ---------------------------------------------------------------- VERSION -- */

describe("VERSION: honest statuses", () => {
  it("version inside affected range is AFFECTED", () => {
    expect(
      evaluateVersion(record({ versionStart: "1.0", versionEnd: "2.5" }), tech({ version: available("2.1") }))
        .status,
    ).toBe("AFFECTED");
  });
  it("version outside affected range is NOT_AFFECTED", () => {
    expect(
      evaluateVersion(record({ versionStart: "1.0", versionEnd: "2.5" }), tech({ version: available("3.0") }))
        .status,
    ).toBe("NOT_AFFECTED");
  });
  it("unknown installed version needs verification", () => {
    expect(
      evaluateVersion(record({ versionStart: "1.0", versionEnd: "2.5" }), tech()).status,
    ).toBe("NEEDS_VERIFICATION");
  });
  it("malformed installed version needs verification", () => {
    expect(
      evaluateVersion(
        record({ versionStart: "1.0", versionEnd: "2.5" }),
        tech({ version: available("spring-release") }),
      ).status,
    ).toBe("NEEDS_VERIFICATION");
  });
  it("free-text range only needs verification", () => {
    expect(
      evaluateVersion(record({ versionNote: "all supported builds" }), tech({ version: available("2.0") }))
        .status,
    ).toBe("NEEDS_VERIFICATION");
  });
  it("reports VERSION_NOT_SUPPLIED when the dataset has no version columns", () => {
    const evaluation = evaluateVersion(record(), tech({ version: available("1.2") }));
    expect(evaluation.status).toBe("VERSION_NOT_SUPPLIED");
    expect(evaluation.explanation).toContain("neither assumed affected nor assumed safe");
  });
  it("out-of-scope records are NOT_APPLICABLE, not falsely evaluated", () => {
    const result = triage(profileOf("Global Retail Bank"), [
      record({ productName: "Enterprise Router OS", productNormalized: "enterprise router os" }),
    ]);
    expect(result.excluded[0]!.versionStatus).toBe("NOT_APPLICABLE");
  });
});

/* --------------------------------------------------------------- SCORING --- */

describe("SCORING: signals, weights, context, confidence", () => {
  const bank = profileOf("Global Retail Bank");
  const score = (r: Partial<VulnerabilityRecord>, t: Partial<OrgTechnology> = {}) => {
    const p = { ...bank, technologies: [tech(t)] };
    return triage(p, [record(r)]).top5[0]!.score;
  };

  it("known-exploited increases priority", () => {
    expect(score({ kev: true })).toBeGreaterThan(score({ kev: false }));
  });
  it("higher EPSS increases priority", () => {
    expect(score({ epss: 0.9 })).toBeGreaterThan(score({ epss: 0.01 }));
  });
  it("higher CVSS increases priority", () => {
    expect(score({ cvss: 9.8 })).toBeGreaterThan(score({ cvss: 4.1 }));
  });
  it("organisation weights change the outcome", () => {
    const kevHeavy = { ...bank, weights: { cvss: 0.1, kev: 0.8, epss: 0.1 } };
    const epssHeavy = { ...bank, weights: { cvss: 0.1, kev: 0.1, epss: 0.8 } };
    const r = record({ kev: true, epss: 0.05, cvss: 5 });
    const a = triage({ ...kevHeavy, technologies: [tech()] }, [r]).top5[0]!.score;
    const b = triage({ ...epssHeavy, technologies: [tech()] }, [r]).top5[0]!.score;
    expect(a).toBeGreaterThan(b);
  });
  it("supplied exposure raises priority, unsupplied exposure contributes zero", () => {
    expect(score({}, { exposure: available("internet-facing") })).toBeGreaterThan(
      score({}, { exposure: available("internal") }),
    );
    const breakdown = triage({ ...bank, technologies: [tech()] }, [record()]).top5[0]!.scoreBreakdown;
    const exposureLine = breakdown.lines.find((l) => l.label === "Exposure context")!;
    expect(exposureLine.value).toBe(0);
    expect(exposureLine.status).toBe("NOT_SUPPLIED");
  });
  it("critical importance raises priority", () => {
    expect(score({}, { importance: available("critical") })).toBeGreaterThan(
      score({}, { importance: available("normal") }),
    );
  });
  it("context modifiers cannot beat strong evidence", () => {
    const strong = score({ cvss: 9.8, kev: true, epss: 0.9 }, { exposure: available("internal"), importance: available("normal") });
    const weak = score({ cvss: 2, kev: false, epss: 0.001 }, { exposure: available("internet-facing"), importance: available("critical") });
    expect(strong).toBeGreaterThan(weak);
  });
  it("bounds the total contextual layer", () => {
    const breakdown = computeScore({
      record: record(),
      profile: bank,
      technology: tech({ exposure: available("internet-facing"), importance: available("critical") }),
      confidenceLabel: "HIGH",
    });
    expect(breakdown.exposureModifier + breakdown.importanceModifier).toBeLessThanOrEqual(12);
  });
  it("risk appetite penalises uncertainty in the documented direction", () => {
    expect(appetiteFactor("Zero-Tolerance")).toBeGreaterThan(appetiteFactor("Low"));
    expect(appetiteFactor("Low")).toBeGreaterThan(appetiteFactor("Moderate"));
    expect(appetiteFactor("Moderate")).toBeGreaterThan(appetiteFactor("High"));
    expect(appetiteFactor(null)).toBe(appetiteFactor("moderate"));

    const uncertain = (appetite: string) =>
      computeScore({
        record: record(),
        profile: { ...bank, riskAppetite: appetite },
        technology: tech(),
        confidenceLabel: "LOW",
      }).uncertaintyPenalty;
    expect(uncertain("Zero-Tolerance")).toBeGreaterThan(uncertain("High"));
  });
  it("priority labels come from configured thresholds", () => {
    expect(priorityLabel(95)).toBe("Critical");
    expect(priorityLabel(65)).toBe("High");
    expect(priorityLabel(45)).toBe("Medium");
    expect(priorityLabel(5)).toBe("Low");
  });
  it("keeps confidence separate from priority", () => {
    const item = triage({ ...bank, technologies: [tech()] }, [record({ kev: true, cvss: 9.8, epss: 0.9 })])
      .top5[0]!;
    expect(item.score).toBeGreaterThan(60);
    expect(item.confidence).toBe("MEDIUM");
    expect(item.confidenceReasons.join(" ")).toContain("no version data is supplied");
  });
});

/* --------------------------------------------------------------- RANKING --- */

describe("RANKING: determinism, dedupe, ties, top N", () => {
  const bank = profileOf("Global Retail Bank");

  it("produces identical output across runs", () => {
    const a = triage(profileOf("Municipal Utility Provider"), dataset);
    const b = triage(profileOf("Municipal Utility Provider"), dataset);
    expect(JSON.stringify(a.top5)).toBe(JSON.stringify(b.top5));
  });

  it("deduplicates by CVE + product and keeps both source rows", () => {
    const result = triage({ ...bank, technologies: [tech()] }, [record(), record({ rowIndex: 3 })]);
    expect(result.summary.candidatesAfterDedupe).toBe(1);
    expect(result.top5).toHaveLength(1);
    expect(result.top5[0]!.sources.find((s) => s.label === "Dataset rows")!.value).toContain("2, 3");
  });

  it("breaks ties deterministically by CVE ID when all evidence is equal", () => {
    const a = record({ cveId: "CVE-2025-0002" });
    const b = record({ cveId: "CVE-2025-0001" });
    const result = triage({ ...bank, technologies: [tech()] }, [a, b]);
    expect(result.top5.map((t) => t.cveId)).toEqual(["CVE-2025-0001", "CVE-2025-0002"]);
    const candidates = dedupe([...result.audit]);
    expect(candidates.length).toBe(2);
  });

  it("identical inputs rank identically", () => {
    const c = triage({ ...bank, technologies: [tech()] }, [record()]).audit[0]!;
    expect(compareCandidates(c, { ...c })).toBe(0);
  });

  it("returns at most topN and never fabricates rows", () => {
    const result = triage(bank, dataset);
    expect(result.top5.length).toBeLessThanOrEqual(5);
    const few = triage({ ...bank, technologies: [tech()] }, [record()]);
    expect(few.top5).toHaveLength(1);
    expect(few.summary.shortfallNote).toContain("Only 1 candidate");
  });

  it("changing the organisation's products removes irrelevant vulnerabilities", () => {
    const narrow = triage(
      { ...bank, technologies: [tech({ product: "Enterprise Router OS", productNormalized: "enterprise router os" })] },
      dataset,
    );
    expect(narrow.top5.every((t) => t.productName === "Enterprise Router OS")).toBe(true);
  });
});

/* ------------------------------------------------ PROPERTY / INVARIANTS ---- */

describe("INVARIANTS", () => {
  const bank = profileOf("Global Retail Bank");
  const breakdownOf = (r: Partial<VulnerabilityRecord>) =>
    computeScore({ record: record(r), profile: bank, technology: tech(), confidenceLabel: "HIGH" });

  it("removing the KEV flag never increases the KEV contribution", () => {
    expect(breakdownOf({ kev: null }).kevContribution).toBeLessThanOrEqual(
      breakdownOf({ kev: true }).kevContribution,
    );
    expect(breakdownOf({ kev: false }).kevContribution).toBe(0);
  });

  it("increasing EPSS never reduces the EPSS contribution", () => {
    let previous = -1;
    [0, 0.1, 0.5, 0.99].forEach((epss) => {
      const value = breakdownOf({ epss }).epssContribution;
      expect(value).toBeGreaterThanOrEqual(previous);
      previous = value;
    });
  });

  it("scores stay inside 0..100", () => {
    triage(bank, dataset).audit.forEach((c) => {
      expect(c.score).toBeGreaterThanOrEqual(0);
      expect(c.score).toBeLessThanOrEqual(100);
    });
  });

  it("a high-CVSS unrelated product never becomes relevant", () => {
    const result = triage({ ...bank, technologies: [tech()] }, [
      record({ productName: "Enterprise Router OS", productNormalized: "enterprise router os", cvss: 10, kev: true, epss: 0.99 }),
    ]);
    expect(result.top5).toHaveLength(0);
    expect(result.excluded[0]!.relevance).toBe("EXCLUDED");
  });

  it("missing evidence contributes zero and is disclosed", () => {
    const r = triage({ ...bank, technologies: [tech()] }, [record({ cvss: null, epss: null, kev: null })])
      .top5[0]!;
    expect(r.scoreBreakdown.cvssContribution).toBe(0);
    expect(r.scoreBreakdown.epssContribution).toBe(0);
    expect(r.scoreBreakdown.kevContribution).toBe(0);
    expect(r.caveats.join(" ")).toContain("No CVSS value supplied");
    expect(r.confidence).not.toBe("HIGH");
  });

  it("derives confidence deterministically per tier", () => {
    const m = (tier: MatchTier, confidence: number) => ({
      tier,
      method: "m",
      confidence,
      canonicalId: null,
      evidence: [],
    });
    const exact = deriveConfidence(m("EXACT_MATCH", 1), "AFFECTED", record());
    const canonical = deriveConfidence(m("CANONICAL_ID_MATCH", 0.9), "AFFECTED", record());
    const alias = deriveConfidence(m("DOCUMENTED_ALIAS", 0.85), "AFFECTED", record());
    const uncertain = deriveConfidence(m("UNCERTAIN_MATCH", 0.6), "AFFECTED", record());
    expect(exact.label).toBe("HIGH");
    expect(canonical.label).toBe("HIGH");
    expect(alias.label).toBe("MEDIUM");
    expect(uncertain.label).toBe("LOW");
  });

});

/* ------------------------------------------------------- GENERALISATION ---- */

describe("GENERALISATION: profiles A/B/C and unseen profile D", () => {
  it("each supplied profile produces its own ranking of its own products", () => {
    const runs = profiles.map((p) => triage(p, dataset));
    runs.forEach((r, i) => {
      const allowed = profiles[i]!.technologies.map((t) => t.product);
      expect(r.top5.length).toBeGreaterThan(0);
      expect(r.top5.every((t) => allowed.includes(t.matchedContext.matchedOrgProduct ?? ""))).toBe(true);
    });
    const [a, b, c] = runs.map((r) => r.top5.map((t) => t.cveId).join("|"));
    expect(new Set([a, b, c]).size).toBe(3);
  });

  it("loads and triages an unseen profile with no code changes", () => {
    const profileD = {
      organizations: [
        {
          org_id: "ORG-D",
          name: "Regional Health Network",
          sector: "Healthcare",
          risk_appetite: "Zero-Tolerance",
          weight_modifiers: { cvss_weight: 0.4, cisa_kev_weight: 0.35, first_epss_weight: 0.25 },
          critical_products: ["Identity Provider SaaS", "Web Application Firewall"],
          technologies: [
            {
              product: "Identity Provider SaaS",
              exposure: "internet-facing",
              importance: "critical",
              service: "Clinician SSO",
              version: "3.2",
            },
          ],
        },
      ],
    };
    const { profiles: loaded, errors } = loadProfiles(profileD);
    expect(errors).toEqual([]);
    const result = triage(loaded[0]!, dataset);
    expect(result.top5).toHaveLength(5);
    expect(result.top5.every((t) => t.why.length >= 3)).toBe(true);
    expect(
      result.top5.every((t) =>
        ["Identity Provider SaaS", "Web Application Firewall"].includes(t.productName),
      ),
    ).toBe(true);
    const idp = loaded[0]!.technologies.find((t) => t.product === "Identity Provider SaaS")!;
    expect(idp.exposure.status).toBe("AVAILABLE");
    expect(idp.version.value).toBe("3.2");
    expect(result.dataAvailability.find((r) => r.field === "Exposure / internet-facing")!.status).toBe(
      "AVAILABLE",
    );
  });

  it("handles an empty profile without fabricating results", () => {
    const { profiles: loaded } = loadProfiles([{ name: "Empty Org", critical_products: [] }]);
    const result = triage(loaded[0]!, dataset);
    expect(result.top5).toHaveLength(0);
    expect(result.summary.shortfallNote).toContain("Only 0");
  });

  it("rejects malformed profile input with a clear error", () => {
    const { profiles: loaded, validation } = loadProfiles([{ sector: "No name here" }]);
    expect(loaded).toHaveLength(0);
    expect(validation.issues[0]?.code).toBe("INVALID_PROFILE");
    expect(validation.issues[0]?.severity).toBe("ERROR");
  });

  it("normalises supplied weights and documents the fallback", () => {
    const { profiles: loaded } = loadProfiles([
      { name: "Sums to two", weight_modifiers: { cvss_weight: 1, cisa_kev_weight: 0.5, first_epss_weight: 0.5 } },
      { name: "No weights" },
    ]);
    const sum = Object.values(loaded[0]!.weights).reduce((a, b) => a + b, 0);
    expect(sum).toBeCloseTo(1, 6);
    expect(loaded[1]!.weightsSupplied).toBe(false);
    expect(loaded[1]!.validationNotes.join(" ")).toContain("equal-weight defaults");
  });
});

/* ------------------------------------------------------------ VALIDATION --- */

describe("VALIDATION: gold-set sanity check and negative test", () => {
  it("maps gold columns to profiles explicitly and reports the method", () => {
    const report = evaluateGoldSet(goldSetCsv, profiles, dataset);
    expect(report.evaluations.length).toBeGreaterThanOrEqual(2);
    report.evaluations.forEach((evaluation) => {
      expect(evaluation.mappingMethod).not.toBe("unmapped");
      expect(evaluation.goldRanking).toHaveLength(5);
      expect(evaluation.systemRanking).toHaveLength(5);
      expect(evaluation.top5Overlap.hits).toBe(5);
      expect(evaluation.top1Agreement).toBe(true);
    });
    expect(report.note).toContain("sanity check");
  });

  it("reports unmapped gold columns instead of guessing", () => {
    const csv =
      "cve_id,product_name,cvss_base_score,cisa_kev,first_epss,practitioner_rank_zzz\nCVE-1,Core Banking Framework,9,True,0.5,1";
    const report = evaluateGoldSet(csv, profiles, dataset);
    expect(report.evaluations).toHaveLength(0);
    expect(report.unmappedColumns).toEqual(["practitioner_rank_zzz"]);
    expect(matchProfileToColumn({ column: "practitioner_rank_zzz", key: "zzz" }, profiles).method).toBe(
      "unmapped",
    );
  });

  it("excludes a high-CVSS irrelevant product from the Top 5", () => {
    const negative = runNegativeTest(profileOf("Global Retail Bank"), dataset);
    expect(negative.found).toBe(true);
    expect(negative.passed).toBe(true);
    expect(negative.excluded).toBe(true);
    expect(negative.cvss).toBeGreaterThanOrEqual(9);
    expect(negative.reason).toContain("does not use the affected product");
  });
});

/* ----------------------------------------------------------- EXPLANATION -- */

describe("EXPLANATION: complete, plain-language, traceable", () => {
  it("top items always carry reason, uncertainty, action and source", () => {
    const result = triage(profileOf("Agile Cloud Tech Startup"), dataset);
    result.top5.forEach((item) => {
      expect(item.why.length).toBeGreaterThan(2);
      expect(item.whatWeKnow.length).toBeGreaterThan(0);
      expect(item.whatToVerify.length).toBeGreaterThan(0);
      expect(item.nextAction.length).toBeGreaterThan(0);
      expect(item.sources.length).toBeGreaterThan(1);
      expect(item.headline).not.toMatch(/^CVE-/);
      expect(item.evidence.plain.kev).toMatch(/Known exploited|Not supplied/);
    });
  });

  it("uses percentages for EPSS while keeping the raw value", () => {
    const item = triage({ ...profileOf("Global Retail Bank"), technologies: [tech()] }, [
      record({ epss: 0.87 }),
    ]).top5[0]!;
    expect(item.evidence.epss).toBe(0.87);
    expect(item.evidence.plain.epss).toContain("87%");
  });

  it("says exactly why version applicability is unknown", () => {
    const item = triage({ ...profileOf("Global Retail Bank"), technologies: [tech()] }, [record()])
      .top5[0]!;
    expect(item.caveats.join(" ")).toContain(
      "Version applicability could not be confirmed because version information is not supplied",
    );
    expect(item.whatWeDontKnow.join(" ")).toContain("no affected-version range");
  });

  it("labels needs-verification items in the priority display", () => {
    const p = {
      ...profileOf("Global Retail Bank"),
      technologies: [tech({ product: "Database Engine", productNormalized: "database engine" })],
    };
    const result = triage(p, [
      record({ productName: "Cloud Database Engine Pro", productNormalized: "cloud database engine pro" }),
    ]);
    expect(result.top5[0]!.priorityDisplay).toBe("Needs verification");
  });
});

/* ---------------------------------------------------------- DEMO SCRIPT ---- */

describe("DEMO: end-to-end checks", () => {
  it("runs all supplied profiles, profile D, negative test and gold check together", () => {
    const runs = profiles.map((p) => triage(p, dataset));
    expect(runs.every((r) => r.top5.length === 5)).toBe(true);

    const { profiles: d } = loadProfiles([
      { org_id: "ORG-D", name: "Demo Unseen Org", critical_products: ["Enterprise Router OS"] },
    ]);
    expect(triage(d[0]!, dataset).top5.length).toBeGreaterThan(0);

    expect(runNegativeTest(profiles[0]!, dataset).passed).toBe(true);
    expect(evaluateGoldSet(goldSetCsv, profiles, dataset).evaluations.length).toBeGreaterThan(1);

    const repeat = profiles.map((p) => triage(p, dataset));
    runs.forEach((r, i) => expect(JSON.stringify(r.top5)).toBe(JSON.stringify(repeat[i]!.top5)));
  });
});
