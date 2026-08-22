/**
 * Gold-set validation. The gold set is used ONLY as a validation signal:
 * production logic contains no gold CVE IDs and no special cases.
 */
import { triage } from "./triage";
import { loadVulnerabilities, parseCsv } from "./loader";
import type { OrganisationProfile, VulnerabilityRecord } from "./types";

export interface GoldColumn {
  column: string;
  key: string;
}

export interface GoldEvaluation {
  profileName: string;
  orgId: string;
  goldColumn: string;
  goldRanking: string[];
  systemRanking: string[];
  top1Agreement: boolean;
  top3Overlap: { hits: number; of: number };
  top5Overlap: { hits: number; of: number };
  meanReciprocalRank: number;
  spearman: number | null;
  pairwiseAgreement: { agreed: number; total: number; ratio: number };
  exactOrder: boolean;
  rows: {
    cveId: string;
    product: string;
    goldRank: number;
    systemRank: number | null;
    score: number;
    inScope: boolean;
  }[];
}

/** Detect practitioner_rank_* columns dynamically (no hard-coded org names). */
export function detectGoldColumns(csvText: string): GoldColumn[] {
  const { headers } = parseCsv(csvText);
  return headers
    .filter((h) => /rank/.test(h))
    .map((h) => ({ column: h, key: h.replace(/^.*rank[_-]?/, "").trim() }))
    .filter((c) => c.key.length > 0);
}

/** Map a gold rank column to a profile by token overlap with the profile name. */
export function matchProfileToColumn(
  column: GoldColumn,
  profiles: OrganisationProfile[],
): OrganisationProfile | null {
  const key = column.key.toLowerCase();
  const scored = profiles
    .map((p) => {
      const nameTokens = p.name.toLowerCase().split(/\s+/);
      const hit = nameTokens.some((t) => t.includes(key) || key.includes(t));
      return { p, hit };
    })
    .filter((x) => x.hit);
  return scored[0]?.p ?? null;
}

export function evaluateGoldSet(
  goldCsv: string,
  profiles: OrganisationProfile[],
): GoldEvaluation[] {
  const { rows } = parseCsv(goldCsv);
  const dataset: VulnerabilityRecord[] = loadVulnerabilities(goldCsv).records;
  const columns = detectGoldColumns(goldCsv);
  const evaluations: GoldEvaluation[] = [];

  for (const column of columns) {
    const profile = matchProfileToColumn(column, profiles);
    if (!profile) continue;

    const goldPairs = rows
      .map((row) => ({
        cveId: (row["cve_id"] ?? "").toUpperCase(),
        product: row["product_name"] ?? "",
        rank: Number(row[column.column]),
      }))
      .filter((r) => r.cveId && Number.isFinite(r.rank))
      .sort((a, b) => a.rank - b.rank);

    const result = triage(profile, dataset, {
      includeOutOfScopeInRanking: true,
      topN: goldPairs.length,
    });
    const systemRanking = result.top5.map((item) => item.cveId);
    const goldRanking = goldPairs.map((g) => g.cveId);

    const top3Hits = goldRanking.slice(0, 3).filter((c) => systemRanking.slice(0, 3).includes(c)).length;
    const top5Hits = goldRanking.slice(0, 5).filter((c) => systemRanking.slice(0, 5).includes(c)).length;

    const mrr =
      goldRanking.length === 0
        ? 0
        : goldRanking.reduce((acc, cve) => {
            const idx = systemRanking.indexOf(cve);
            return acc + (idx >= 0 ? 1 / (idx + 1) : 0);
          }, 0) / goldRanking.length;

    const paired = goldPairs
      .map((g) => ({ gold: g.rank, system: systemRanking.indexOf(g.cveId) + 1 }))
      .filter((p) => p.system > 0);
    const spearman = paired.length >= 3 ? spearmanCorrelation(paired) : null;

    let agreed = 0;
    let total = 0;
    for (let i = 0; i < paired.length; i += 1) {
      for (let j = i + 1; j < paired.length; j += 1) {
        total += 1;
        const a = paired[i]!;
        const b = paired[j]!;
        const goldOrder = a.gold < b.gold;
        const sysOrder = a.system < b.system;
        if (goldOrder === sysOrder) agreed += 1;
      }
    }

    evaluations.push({
      profileName: profile.name,
      orgId: profile.orgId,
      goldColumn: column.column,
      goldRanking,
      systemRanking,
      top1Agreement: goldRanking[0] === systemRanking[0],
      top3Overlap: { hits: top3Hits, of: Math.min(3, goldRanking.length) },
      top5Overlap: { hits: top5Hits, of: Math.min(5, goldRanking.length) },
      meanReciprocalRank: Number(mrr.toFixed(3)),
      spearman: spearman === null ? null : Number(spearman.toFixed(3)),
      pairwiseAgreement: {
        agreed,
        total,
        ratio: total ? Number((agreed / total).toFixed(3)) : 0,
      },
      exactOrder: goldRanking.join("|") === systemRanking.join("|"),
      rows: goldPairs.map((g) => {
        const candidate = result.audit.find(
          (c) => c.cveId === g.cveId && c.productName === g.product,
        );
        const systemRank = systemRanking.indexOf(g.cveId) + 1;
        return {
          cveId: g.cveId,
          product: g.product,
          goldRank: g.rank,
          systemRank: systemRank > 0 ? systemRank : null,
          score: candidate?.score ?? 0,
          inScope: candidate?.scopeTier === 0,
        };
      }),
    });
  }

  return evaluations;
}

function spearmanCorrelation(pairs: { gold: number; system: number }[]): number {
  const n = pairs.length;
  const dSquaredSum = pairs.reduce((acc, p) => acc + (p.gold - p.system) ** 2, 0);
  return 1 - (6 * dSquaredSum) / (n * (n * n - 1));
}

/**
 * Negative test: locate a high-severity (CVSS >= threshold) record whose
 * product is NOT in the organisation profile, and confirm the engine excludes it.
 */
export function runNegativeTest(
  profile: OrganisationProfile,
  dataset: VulnerabilityRecord[],
  cvssThreshold = 9.0,
) {
  const result = triage(profile, dataset);
  const candidate = result.excluded
    .filter((c) => (c.record.cvss ?? 0) >= cvssThreshold)
    .sort((a, b) => (b.record.cvss ?? 0) - (a.record.cvss ?? 0))[0];
  const top5Ids = new Set(result.top5.map((t) => `${t.cveId}::${t.productName}`));
  return {
    found: !!candidate,
    passed: !!candidate && !top5Ids.has(`${candidate.cveId}::${candidate.productName}`),
    cveId: candidate?.cveId ?? null,
    product: candidate?.productName ?? null,
    cvss: candidate?.record.cvss ?? null,
    reason: candidate?.excludedReason ?? null,
    top5MaxCvss: Math.max(...result.top5.map((t) => t.evidence.cvss ?? 0), 0),
  };
}
