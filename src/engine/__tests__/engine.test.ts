import { describe, expect, it } from "vitest";
import { loadProfiles, loadVulnerabilities, parseCsv } from "../loader";
import { evaluateVersion, matchProduct } from "../matching";
import { triage } from "../triage";
import { evaluateGoldSet, runNegativeTest } from "../evaluation";
import { getSuppliedData } from "../dataset";
import { goldSetCsv } from "@/data";
import type { OrgTechnology, VulnerabilityRecord } from "../types";

const supplied = getSuppliedData();
const profiles = supplied.profiles;
const dataset = supplied.dataset.records;

function tech(overrides: Partial<OrgTechnology> = {}): OrgTechnology {
  return {
    product: "Core Banking Framework",
    productNormalized: "core banking framework",
    vendor: null,
    version: null,
    exposure: "unknown",
    importance: "critical",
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

describe("data loading", () => {
  it("loads the supplied dataset and profiles", () => {
    expect(dataset.length).toBe(540);
    expect(profiles.length).toBe(3);
    expect(supplied.dataset.errors).toEqual([]);
    expect(supplied.profileErrors).toEqual([]);
  });
});

describe("TEST 1-4: matching", () => {
  it("TEST 1 exact vendor/product match", () => {
    expect(matchProduct(record(), tech()).method).toBe("normalized_exact");
  });
  it("TEST 2 case-insensitive matching", () => {
    const m = matchProduct(record({ productName: "CORE BANKING FRAMEWORK", productNormalized: "core banking framework" }), tech());
    expect(m.status).toBe("MATCHED");
  });
  it("TEST 3 whitespace normalisation", () => {
    const { records } = loadVulnerabilities(
      "cve_id,product_name,cvss_base_score,cisa_kev,first_epss\nCVE-1,'  Core   Banking Framework  ',7,TRUE,0.5".replace(/'/g, ""),
    );
    expect(records[0]!.productNormalized).toBe("core banking framework");
    expect(matchProduct(records[0]!, tech()).status).toBe("MATCHED");
  });
  it("TEST 4 documented alias matching", () => {
    const m = matchProduct(record(), tech({ product: "Core Banking", productNormalized: "core banking" }));
    expect(m.method).toBe("documented_alias");
    expect(m.confidence).toBeLessThan(1);
  });
  it("does not match unrelated products", () => {
    expect(
      matchProduct(record({ productName: "Enterprise Router OS", productNormalized: "enterprise router os" }), tech())
        .status,
    ).toBe("NO_MATCH");
  });
});

describe("TEST 5-8: version handling", () => {
  it("TEST 5 version inside affected range is AFFECTED", () => {
    const evaluation = evaluateVersion(
      record({ versionStart: "1.0", versionEnd: "2.5" }),
      tech({ version: "2.1" }),
    );
    expect(evaluation.status).toBe("AFFECTED");
  });
  it("TEST 6 version outside affected range is NOT_AFFECTED", () => {
    expect(
      evaluateVersion(record({ versionStart: "1.0", versionEnd: "2.5" }), tech({ version: "3.0" })).status,
    ).toBe("NOT_AFFECTED");
  });
  it("TEST 7 unknown installed version needs verification", () => {
    expect(
      evaluateVersion(record({ versionStart: "1.0", versionEnd: "2.5" }), tech({ version: null })).status,
    ).toBe("NEEDS_VERIFICATION");
  });
  it("TEST 8 malformed version needs verification", () => {
    expect(
      evaluateVersion(record({ versionStart: "1.0", versionEnd: "2.5" }), tech({ version: "spring-release" }))
        .status,
    ).toBe("NEEDS_VERIFICATION");
  });
  it("reports VERSION_NOT_PROVIDED when the dataset has no version columns", () => {
    expect(evaluateVersion(record(), tech({ version: "1.2" })).status).toBe("VERSION_NOT_PROVIDED");
  });
});

describe("TEST 9-13: ranking signals", () => {
  const bank = profileOf("Global Retail Bank");
  const score = (r: Partial<VulnerabilityRecord>, t: Partial<OrgTechnology> = {}) => {
    const p = { ...bank, technologies: [tech(t)] };
    return triage(p, [record(r)]).top5[0]!.score;
  };

  it("TEST 9 KEV true increases priority", () => {
    expect(score({ kev: true })).toBeGreaterThan(score({ kev: false }));
  });
  it("TEST 10 higher EPSS increases priority", () => {
    expect(score({ epss: 0.9 })).toBeGreaterThan(score({ epss: 0.01 }));
  });
  it("TEST 11 higher CVSS increases priority", () => {
    expect(score({ cvss: 9.8 })).toBeGreaterThan(score({ cvss: 4.1 }));
  });
  it("TEST 12 internet-facing exposure increases priority", () => {
    expect(score({}, { exposure: "internet-facing" })).toBeGreaterThan(score({}, { exposure: "internal" }));
  });
  it("TEST 13 critical importance increases priority", () => {
    expect(score({}, { importance: "critical" })).toBeGreaterThan(score({}, { importance: "normal" }));
  });
  it("context modifiers cannot beat strong evidence", () => {
    const strong = score({ cvss: 9.8, kev: true, epss: 0.9 }, { exposure: "internal", importance: "normal" });
    const weak = score({ cvss: 2.0, kev: false, epss: 0.001 }, { exposure: "internet-facing", importance: "critical" });
    expect(strong).toBeGreaterThan(weak);
  });
});

describe("TEST 14-16: personalisation, negative test, dedupe", () => {
  it("TEST 14 different organisations produce different rankings", () => {
    const bank = triage(profileOf("Global Retail Bank"), dataset).top5.map((t) => t.cveId);
    const startup = triage(profileOf("Agile Cloud Tech Startup"), dataset).top5.map((t) => t.cveId);
    const utility = triage(profileOf("Municipal Utility Provider"), dataset).top5.map((t) => t.cveId);
    expect(bank).not.toEqual(startup);
    expect(startup).not.toEqual(utility);
    expect(bank).not.toEqual(utility);
  });

  it("TEST 15 high-CVSS irrelevant product is excluded from the Top 5", () => {
    const negative = runNegativeTest(profileOf("Global Retail Bank"), dataset);
    expect(negative.found).toBe(true);
    expect(negative.passed).toBe(true);
    expect(negative.cvss).toBeGreaterThanOrEqual(9);
  });

  it("TEST 16 duplicate CVE + product collapses to one result", () => {
    const duplicated = [record(), record({ rowIndex: 3 })];
    const result = triage({ ...profileOf("Global Retail Bank"), technologies: [tech()] }, duplicated);
    expect(result.summary.candidatesAfterDedupe).toBe(1);
    expect(result.top5).toHaveLength(1);
    expect(result.top5[0]!.sources.length).toBeGreaterThan(0);
  });
});

describe("TEST 17-19: missing evidence handled safely", () => {
  const bank = profileOf("Global Retail Bank");
  it("TEST 17 missing EPSS", () => {
    const r = triage({ ...bank, technologies: [tech()] }, [record({ epss: null })]);
    expect(r.top5[0]!.evidence.epss).toBeNull();
    expect(r.top5[0]!.scoreBreakdown.epssContribution).toBe(0);
  });
  it("TEST 18 missing CVSS", () => {
    const r = triage({ ...bank, technologies: [tech()] }, [record({ cvss: null })]);
    expect(r.top5[0]!.scoreBreakdown.cvssContribution).toBe(0);
    expect(r.top5[0]!.caveats.join(" ")).toContain("No CVSS value supplied");
  });
  it("TEST 19 missing KEV", () => {
    const r = triage({ ...bank, technologies: [tech()] }, [record({ kev: null })]);
    expect(r.top5[0]!.scoreBreakdown.kevContribution).toBe(0);
    expect(r.top5[0]!.confidence).not.toBe("HIGH");
  });
  it("invalid numeric cells are treated as not supplied", () => {
    const { records } = loadVulnerabilities(
      "cve_id,product_name,cvss_base_score,cisa_kev,first_epss\nCVE-9,Core Banking Framework,abc,maybe,xyz",
    );
    expect(records[0]!.cvss).toBeNull();
    expect(records[0]!.kev).toBeNull();
    expect(records[0]!.epss).toBeNull();
    expect(records[0]!.dataIssues.length).toBe(3);
  });
});

describe("TEST 20: unseen Profile D", () => {
  const profileD = {
    organizations: [
      {
        org_id: "ORG-D",
        name: "Regional Health Network",
        sector: "Healthcare",
        risk_appetite: "Low",
        weight_modifiers: { cvss_weight: 0.4, cisa_kev_weight: 0.35, first_epss_weight: 0.25 },
        critical_products: ["Identity Provider SaaS", "Web Application Firewall"],
        technologies: [
          { product: "Identity Provider SaaS", exposure: "internet-facing", importance: "critical", service: "Clinician SSO" },
        ],
      },
    ],
  };

  it("loads and triages an unseen profile with no code changes", () => {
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
  });

  it("handles an empty profile without fabricating results", () => {
    const { profiles: loaded } = loadProfiles([{ name: "Empty Org", critical_products: [] }]);
    const result = triage(loaded[0]!, dataset);
    expect(result.top5).toHaveLength(0);
    expect(result.summary.shortfallNote).toContain("Only 0");
  });

  it("rejects malformed profile input with a clear error", () => {
    const { profiles: loaded, errors } = loadProfiles([{ sector: "No name here" }]);
    expect(loaded).toHaveLength(0);
    expect(errors[0]).toContain("failed validation");
  });
});

describe("TEST 21: gold-set evaluation", () => {
  it("runs and reports metrics for each practitioner rank column", () => {
    const evaluations = evaluateGoldSet(goldSetCsv, profiles);
    expect(evaluations.length).toBeGreaterThanOrEqual(2);
    evaluations.forEach((evaluation) => {
      expect(evaluation.goldRanking).toHaveLength(5);
      expect(evaluation.systemRanking).toHaveLength(5);
      expect(evaluation.top5Overlap.hits).toBe(5);
      expect(evaluation.top1Agreement).toBe(true);
    });
  });
});

describe("determinism and CSV robustness", () => {
  it("produces identical output across runs", () => {
    const a = triage(profileOf("Municipal Utility Provider"), dataset);
    const b = triage(profileOf("Municipal Utility Provider"), dataset);
    expect(JSON.stringify(a.top5)).toBe(JSON.stringify(b.top5));
  });
  it("flags malformed CSV rows instead of crashing", () => {
    const { records, summary } = loadVulnerabilities(
      "cve_id,product_name,cvss_base_score,cisa_kev,first_epss\nCVE-1,Core Banking Framework,7\nCVE-2,Cloud Database Engine,8,False,0.2",
    );
    expect(records).toHaveLength(2);
    expect(summary.malformedRows).toBe(1);
  });
  it("skips rows with no identity and reports why", () => {
    const { records, errors } = loadVulnerabilities(
      "cve_id,product_name,cvss_base_score,cisa_kev,first_epss\n,Core Banking Framework,7,False,0.1",
    );
    expect(records).toHaveLength(0);
    expect(errors[0]).toContain("missing cve_id");
  });
  it("parses quoted CSV cells", () => {
    const { rows } = parseCsv('a,b\n"x,1",y');
    expect(rows[0]!["a"]).toBe("x,1");
  });
  it("top 5 items always carry reason, confidence, source and next action", () => {
    const result = triage(profileOf("Agile Cloud Tech Startup"), dataset);
    result.top5.forEach((item) => {
      expect(item.why.length).toBeGreaterThan(2);
      expect(item.confidence).toBeTruthy();
      expect(item.sources.length).toBeGreaterThan(1);
      expect(item.nextAction.length).toBeGreaterThan(0);
      expect(item.headline).not.toMatch(/^CVE-/);
    });
  });
});
