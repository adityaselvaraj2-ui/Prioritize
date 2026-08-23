/**
 * Rank-gap explanation ("Why is this not #1?" / "Why does this outrank that?").
 *
 * Explanations are assembled only from actual score components and validated
 * record facts. No new claim is ever produced here.
 */
import type { Candidate } from "./types";

export interface RankGapLine {
  component: string;
  candidate: number;
  leader: number;
  delta: number;
}

export interface RankGap {
  leaderCveId: string;
  leaderProduct: string;
  scoreDelta: number;
  lines: RankGapLine[];
  /** Plain-language sentences, strongest differentiator first. */
  sentences: string[];
}

const COMPONENTS: { label: string; pick: (c: Candidate) => number }[] = [
  { label: "CVSS severity", pick: (c) => c.breakdown.cvssContribution },
  { label: "Known exploited (KEV)", pick: (c) => c.breakdown.kevContribution },
  { label: "EPSS likelihood", pick: (c) => c.breakdown.epssContribution },
  { label: "Exposure context", pick: (c) => c.breakdown.exposureModifier },
  { label: "Service importance", pick: (c) => c.breakdown.importanceModifier },
  { label: "Uncertainty adjustment", pick: (c) => -c.breakdown.uncertaintyPenalty },
];

function round(value: number): number {
  return Math.round(value * 10) / 10;
}

/**
 * Explain why `candidate` ranks below `leader`. Returns null when the candidate
 * IS the leader (nothing to explain) — callers render the leader differently.
 */
export function explainRankGap(candidate: Candidate, leader: Candidate): RankGap | null {
  if (candidate === leader || (candidate.cveId === leader.cveId && candidate.productName === leader.productName))
    return null;

  const lines: RankGapLine[] = COMPONENTS.map(({ label, pick }) => {
    const mine = round(pick(candidate));
    const theirs = round(pick(leader));
    return { component: label, candidate: mine, leader: theirs, delta: round(mine - theirs) };
  });

  const sentences: string[] = [];
  const scoreDelta = round(candidate.score - leader.score);

  const behind = lines.filter((l) => l.delta < 0).sort((a, b) => a.delta - b.delta);
  const ahead = lines.filter((l) => l.delta > 0).sort((a, b) => b.delta - a.delta);

  if (scoreDelta === 0) {
    sentences.push(
      `${candidate.cveId} and ${leader.cveId} score identically (${candidate.score}); the documented tie-breakers (known-exploited, EPSS, CVSS, confidence, match confidence, CVE ID) decided the order.`,
    );
  } else {
    sentences.push(
      `${candidate.cveId} scores ${candidate.score} against ${leader.score} for ${leader.cveId} — ${Math.abs(scoreDelta)} points lower for this organisation's weighting.`,
    );
  }

  if (ahead.length) {
    sentences.push(
      `It is ahead on ${ahead
        .map((l) => `${l.component.toLowerCase()} (+${l.delta})`)
        .join(", ")}.`,
    );
  }
  if (behind.length) {
    sentences.push(
      `It falls behind on ${behind
        .map((l) => `${l.component.toLowerCase()} (${l.delta})`)
        .join(", ")}.`,
    );
  }

  // Factual, evidence-only differentiators.
  if (leader.record.kev === true && candidate.record.kev !== true)
    sentences.push(
      `${leader.cveId} is listed as known-exploited in the supplied dataset and ${candidate.cveId} is not, which this organisation weights at ${(leaderWeightShare(leader) * 100).toFixed(0)}% of the evidence score.`,
    );
  if (
    leader.matchedTechnology?.importance.value === "critical" &&
    candidate.matchedTechnology?.importance.value !== "critical"
  )
    sentences.push(
      `${leader.productName} is treated as business-critical for this organisation (inferred from critical_products), which adds a bounded context modifier.`,
    );
  if (candidate.confidenceLabel !== leader.confidenceLabel)
    sentences.push(
      `Confidence differs (${candidate.confidenceLabel} vs ${leader.confidenceLabel}), so a larger uncertainty adjustment applies to ${candidate.cveId}.`,
    );

  return {
    leaderCveId: leader.cveId,
    leaderProduct: leader.productName,
    scoreDelta,
    lines,
    sentences,
  };
}

function leaderWeightShare(leader: Candidate): number {
  const b = leader.breakdown;
  const total = b.cvssContribution + b.kevContribution + b.epssContribution;
  return total > 0 ? b.kevContribution / total : 0;
}

/**
 * Explain why an excluded high-severity record is not in the Top 5.
 * Used by the "Why not this high-CVSS CVE?" view.
 */
export function explainExclusion(candidate: Candidate): string {
  const cvss = candidate.record.cvss === null ? "no CVSS value" : `CVSS ${candidate.record.cvss}`;
  const kev = candidate.record.kev === true ? ", is listed as known-exploited" : "";
  return `${candidate.cveId} carries ${cvss}${kev}, but it affects ${candidate.productName}, which does not appear in this organisation's profile. ${candidate.excludedReason ?? ""}`.trim();
}
