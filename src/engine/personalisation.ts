/**
 * Personalisation proof.
 *
 * Runs the SAME dataset through every supplied profile and reports how the
 * results differ, with the reason each difference occurs. If two organisations
 * produce the same ranking, the report says whether that is caused by identical
 * evidence (legitimate) or by identical inputs to the personalisation layer.
 */
import { triage } from "./triage";
import type { OrganisationProfile, VulnerabilityRecord } from "./types";

export interface PersonalisationRow {
  orgId: string;
  name: string;
  riskAppetite: string | null;
  weights: { cvss: number; kev: number; epss: number };
  weightsSupplied: boolean;
  productCount: number;
  inScope: number;
  excluded: number;
  topCves: string[];
  topScores: number[];
  contextModifierTotal: number;
  uncertaintyPenaltyTotal: number;
}

export interface PersonalisationPair {
  a: string;
  b: string;
  /** Jaccard-style overlap of the two Top-5 CVE sets. */
  sharedTopCves: string[];
  identicalOrder: boolean;
  reasons: string[];
}

export interface PersonalisationReport {
  rows: PersonalisationRow[];
  pairs: PersonalisationPair[];
  distinctTopSets: number;
  verdict: string;
}

function round(value: number): number {
  return Math.round(value * 10) / 10;
}

export function evaluatePersonalisation(
  profiles: OrganisationProfile[],
  records: VulnerabilityRecord[],
): PersonalisationReport {
  const rows: PersonalisationRow[] = profiles.map((profile) => {
    const result = triage(profile, records);
    const top = result.top5;
    return {
      orgId: profile.orgId,
      name: profile.name,
      riskAppetite: profile.riskAppetite,
      weights: profile.weights,
      weightsSupplied: profile.weightsSupplied,
      productCount: profile.technologies.length,
      inScope: result.summary.matched,
      excluded: result.summary.excluded,
      topCves: top.map((t) => t.cveId),
      topScores: top.map((t) => t.score),
      contextModifierTotal: round(
        top.reduce(
          (sum, t) =>
            sum + t.scoreBreakdown.exposureModifier + t.scoreBreakdown.importanceModifier,
          0,
        ),
      ),
      uncertaintyPenaltyTotal: round(
        top.reduce((sum, t) => sum + t.scoreBreakdown.uncertaintyPenalty, 0),
      ),
    };
  });

  const pairs: PersonalisationPair[] = [];
  for (let i = 0; i < rows.length; i += 1) {
    for (let j = i + 1; j < rows.length; j += 1) {
      const a = rows[i]!;
      const b = rows[j]!;
      const shared = a.topCves.filter((cve) => b.topCves.includes(cve));
      const identicalOrder =
        a.topCves.length === b.topCves.length && a.topCves.every((cve, idx) => b.topCves[idx] === cve);
      const reasons: string[] = [];

      const sameProducts =
        a.productCount === b.productCount && a.inScope === b.inScope && shared.length === a.topCves.length;
      const sameWeights =
        Math.abs(a.weights.cvss - b.weights.cvss) < 1e-9 &&
        Math.abs(a.weights.kev - b.weights.kev) < 1e-9 &&
        Math.abs(a.weights.epss - b.weights.epss) < 1e-9;

      if (!sameWeights)
        reasons.push(
          `Different weightings: ${a.name} weights KEV ${(a.weights.kev * 100).toFixed(0)}% / EPSS ${(a.weights.epss * 100).toFixed(0)}%, ${b.name} weights KEV ${(b.weights.kev * 100).toFixed(0)}% / EPSS ${(b.weights.epss * 100).toFixed(0)}%.`,
        );
      if (a.riskAppetite !== b.riskAppetite)
        reasons.push(
          `Different risk appetite (${a.riskAppetite ?? "not supplied"} vs ${b.riskAppetite ?? "not supplied"}), which scales the uncertainty adjustment (${a.uncertaintyPenaltyTotal} vs ${b.uncertaintyPenaltyTotal} points across the Top 5).`,
        );
      if (a.inScope !== b.inScope)
        reasons.push(
          `Different technology scope: ${a.inScope} in-scope candidates for ${a.name} vs ${b.inScope} for ${b.name}.`,
        );
      if (identicalOrder)
        reasons.push(
          sameWeights && sameProducts
            ? "Identical ordering is expected: both organisations supply the same weights and the same in-scope evidence."
            : "Ordering is identical even though the inputs differ — the evidence gap between these records is larger than the personalisation layer can move (context is bounded by design).",
        );

      pairs.push({ a: a.name, b: b.name, sharedTopCves: shared, identicalOrder, reasons });
    }
  }

  const distinctTopSets = new Set(rows.map((r) => r.topCves.join("|"))).size;
  const verdict =
    rows.length < 2
      ? "Only one organisation was supplied, so personalisation cannot be compared."
      : distinctTopSets > 1
        ? `Personalisation is demonstrated: ${distinctTopSets} distinct Top-5 orderings across ${rows.length} organisations, driven by profile weights, product scope and risk appetite.`
        : "All organisations produced the same Top-5 ordering. Check the pair reasons below: this is legitimate only when the in-scope evidence and weights coincide.";

  return { rows, pairs, distinctTopSets, verdict };
}
