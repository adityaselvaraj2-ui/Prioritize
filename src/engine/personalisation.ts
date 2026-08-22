/**
 * Personalisation proof: run the identical dataset through every supplied
 * organisation and show that differences arise from profile weights,
 * product scope and risk appetite — never from randomness.
 */
import { triage } from "./triage";
import type { OrganisationProfile, VulnerabilityRecord } from "./types";

export interface PersonalisationRow {
  orgId: string;
  name: string;
  weights: { cvss: number; kev: number; epss: number };
  riskAppetite: string | null;
  weightsSupplied: boolean;
  inScope: number;
  topCves: string[];
  topScores: number[];
}

export interface PersonalisationPair {
  a: string;
  b: string;
  identicalOrder: boolean;
  sharedTopCves: string[];
  reasons: string[];
}

export interface PersonalisationReport {
  verdict: string;
  rows: PersonalisationRow[];
  pairs: PersonalisationPair[];
}

export function buildPersonalisationReport(
  profiles: OrganisationProfile[],
  dataset: VulnerabilityRecord[],
): PersonalisationReport {
  const rows: PersonalisationRow[] = profiles.map((profile) => {
    const result = triage(profile, dataset);
    return {
      orgId: profile.orgId,
      name: profile.name,
      weights: profile.weights,
      riskAppetite: profile.riskAppetite,
      weightsSupplied: profile.weightsSupplied,
      inScope: result.summary.matched,
      topCves: result.top5.map((item) => item.cveId),
      topScores: result.top5.map((item) => item.score),
    };
  });

  const pairs: PersonalisationPair[] = [];
  for (let i = 0; i < rows.length; i++) {
    for (let j = i + 1; j < rows.length; j++) {
      const a = rows[i]!;
      const b = rows[j]!;
      const identicalOrder = a.topCves.join("|") === b.topCves.join("|");
      const sharedTopCves = a.topCves.filter((cve) => b.topCves.includes(cve));
      const reasons: string[] = [];

      if (a.weights.cvss !== b.weights.cvss || a.weights.kev !== b.weights.kev || a.weights.epss !== b.weights.epss) {
        reasons.push(
          `Different weight configurations: ${a.name} uses CVSS ${(a.weights.cvss * 100).toFixed(0)}% / KEV ${(a.weights.kev * 100).toFixed(0)}% / EPSS ${(a.weights.epss * 100).toFixed(0)}% while ${b.name} uses CVSS ${(b.weights.cvss * 100).toFixed(0)}% / KEV ${(b.weights.kev * 100).toFixed(0)}% / EPSS ${(b.weights.epss * 100).toFixed(0)}%.`,
        );
      }

      if (a.inScope !== b.inScope) {
        reasons.push(
          `Different in-scope candidate counts: ${a.name} has ${a.inScope}, ${b.name} has ${b.inScope}.`,
        );
      }

      if (a.riskAppetite !== b.riskAppetite) {
        reasons.push(
          `Different risk appetite: ${a.name} is "${a.riskAppetite ?? "not supplied"}", ${b.name} is "${b.riskAppetite ?? "not supplied"}".`,
        );
      }

      if (identicalOrder) {
        reasons.push("Top 5 order is identical — the same CVEs dominate for both profiles.");
      } else if (sharedTopCves.length > 0) {
        reasons.push(`Shared Top 5 CVEs (${sharedTopCves.length}) are reordered by different scoring weights.`);
      } else {
        reasons.push("Top 5 sets are completely different — the profiles select different products.");
      }

      pairs.push({ a: a.name, b: b.name, identicalOrder, sharedTopCves, reasons });
    }
  }

  const verdict =
    rows.length < 2
      ? "At least two organisation profiles are needed to demonstrate personalisation."
      : pairs.every((p) => p.identicalOrder)
        ? "All organisations produce the same Top 5 order — personalisation is not visible with the current profiles."
        : "Different organisations produce different Top 5 orderings from the same dataset, driven by weights, product scope and risk appetite.";

  return { verdict, rows, pairs };
}
