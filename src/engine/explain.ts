/**
 * Deterministic explanation engine. Every sentence is derived from validated
 * record/profile facts. Nothing is generated speculatively and no LLM is used.
 */
import type { Candidate, OrganisationProfile, TriageResultItem } from "./types";
import { priorityLabel } from "./scoring";

/** Consequence-first headline: the CVE ID is never the headline. */
export function buildHeadline(candidate: Candidate): string {
  const parts: string[] = [];
  if (candidate.record.kev === true) parts.push("Known-exploited vulnerability");
  else if ((candidate.record.epss ?? 0) >= 0.5) parts.push("Vulnerability with high exploitation likelihood");
  else if ((candidate.record.cvss ?? 0) >= 9) parts.push("Critical-severity vulnerability");
  else parts.push("Vulnerability");

  const tech = candidate.matchedTechnology;
  const exposureWord =
    tech && tech.exposure !== "unknown" ? `${tech.exposure} ` : "";
  const importanceWord = tech && tech.importance === "critical" ? "business-critical " : "";
  if (tech) {
    parts.push(`affecting the ${exposureWord}${importanceWord}${tech.product}`);
  } else {
    parts.push(`affecting ${candidate.productName} — a product not listed in this organisation's profile`);
  }
  return parts.join(" ");
}

export function buildWhy(candidate: Candidate, profile: OrganisationProfile): string[] {
  const why: string[] = [];
  const r = candidate.record;
  const tech = candidate.matchedTechnology;

  if (tech) {
    why.push(
      `Product "${r.productName}" matches the organisation technology "${tech.product}" (match method: ${candidate.matchMethod}, confidence ${candidate.matchConfidence}).`,
    );
    if (tech.importance === "critical")
      why.push(`The profile lists this product as critical (source field: ${tech.sourceField}).`);
    if (tech.exposure !== "unknown")
      why.push(`The associated asset exposure is recorded as "${tech.exposure}".`);
  } else {
    why.push(
      `Product "${r.productName}" is not present in this organisation's profile, so it is out of scope for prioritisation.`,
    );
  }

  if (r.kev === true)
    why.push(
      `Listed in CISA KEV in the supplied dataset (weighted ${(profile.weights.kev * 100).toFixed(0)}% for this organisation).`,
    );
  else if (r.kev === false) why.push("Not listed in CISA KEV in the supplied dataset.");
  else why.push("The supplied record has no KEV value; this signal contributes nothing.");

  if (r.epss !== null)
    why.push(
      `EPSS exploitation likelihood is ${r.epss} (weighted ${(profile.weights.epss * 100).toFixed(0)}% for this organisation).`,
    );
  if (r.cvss !== null)
    why.push(
      `CVSS base score is ${r.cvss}/10 (weighted ${(profile.weights.cvss * 100).toFixed(0)}% for this organisation).`,
    );

  why.push(candidate.versionExplanation);
  why.push(
    `Overall confidence that this vulnerability applies: ${candidate.confidenceLabel}; priority score ${candidate.score}/100.`,
  );
  return why;
}

/** Impact wording stays strictly within what the supplied evidence supports. */
export function buildImpact(candidate: Candidate): string {
  const tech = candidate.matchedTechnology;
  const target = tech ? tech.product : candidate.productName;
  const service = tech?.service ? ` (${tech.service})` : "";
  const sentences: string[] = [];

  if (candidate.record.kev === true) {
    sentences.push(
      `The supplied dataset records this vulnerability as known-exploited, so an attacker may be able to exploit ${target}${service}, potentially affecting the availability or integrity of the associated service.`,
    );
  } else if ((candidate.record.epss ?? 0) >= 0.5) {
    sentences.push(
      `Exploitation likelihood is elevated in the supplied data, so an attacker may be able to exploit ${target}${service}, potentially affecting the associated service.`,
    );
  } else {
    sentences.push(
      `An attacker may be able to exploit ${target}${service}, potentially affecting the associated service.`,
    );
  }

  if (tech?.importance === "critical")
    sentences.push("The organisation profile marks this product as critical to its operations.");
  sentences.push(
    "The supplied dataset contains no exploit detail or impact description, so no more specific consequence is claimed.",
  );
  return sentences.join(" ");
}

export function buildNextAction(candidate: Candidate): string[] {
  const actions: string[] = [];
  const tech = candidate.matchedTechnology;

  if (candidate.versionStatus === "VERSION_NOT_PROVIDED" || candidate.versionStatus === "NEEDS_VERIFICATION") {
    actions.push(
      `Confirm which version of ${tech?.product ?? candidate.productName} is deployed and whether the affected component is in use.`,
    );
  }
  if (candidate.matchStatus === "UNCERTAIN") {
    actions.push(
      "Confirm the product identity with the system owner before scheduling remediation (the product name match is not exact).",
    );
  }
  if (candidate.record.kev === true) {
    actions.push(
      "Treat as a priority remediation item: review the vendor's security advisory and apply the vendor-supplied update through normal change management.",
    );
  } else {
    actions.push(
      "Review the vendor's remediation guidance and schedule the vendor-supplied update through normal change management.",
    );
  }
  if (tech && tech.exposure === "unknown") {
    actions.push("Record the asset's network exposure and owner so future triage can account for reachability.");
  }
  actions.push("Escalate to the responsible system owner and track to closure.");
  return actions;
}

export function buildSources(candidate: Candidate): { label: string; value: string }[] {
  const r = candidate.record;
  const sources: { label: string; value: string }[] = [
    { label: "CVE ID", value: r.cveId },
    { label: "Dataset row", value: `vulnerabilities.csv row ${r.rowIndex}` },
    {
      label: "Supplied fields",
      value: Object.entries(r.original)
        .filter(([key]) => key !== "__malformed")
        .map(([key, value]) => `${key}=${value || "(empty)"}`)
        .join(", "),
    },
  ];
  if (r.referenceUrl) sources.push({ label: "Reference URL", value: r.referenceUrl });
  if (r.sourceSnapshotDate) sources.push({ label: "Snapshot date", value: r.sourceSnapshotDate });
  sources.push({
    label: "Signal provenance",
    value:
      "CVSS / CISA KEV / EPSS values are taken verbatim from the supplied offline dataset. No live NVD, CISA or EPSS lookup is performed.",
  });
  return sources;
}

export function buildCaveats(candidate: Candidate): string[] {
  const caveats: string[] = [];
  if (candidate.versionStatus === "VERSION_NOT_PROVIDED")
    caveats.push("Version applicability could not be verified: the dataset supplies no affected-version fields.");
  if (candidate.versionStatus === "NEEDS_VERIFICATION")
    caveats.push("Version could not be safely verified.");
  if (candidate.matchStatus === "UNCERTAIN")
    caveats.push("Product match is uncertain; treated as a lower-confidence candidate.");
  candidate.record.dataIssues.forEach((issue) => caveats.push(issue));
  if (candidate.record.cvss === null) caveats.push("No CVSS value supplied for this record.");
  if (candidate.record.epss === null) caveats.push("No EPSS value supplied for this record.");
  if (candidate.record.kev === null) caveats.push("No KEV value supplied for this record.");
  return caveats;
}

export function toResultItem(
  candidate: Candidate,
  rank: number,
  profile: OrganisationProfile,
): TriageResultItem {
  return {
    rank,
    cveId: candidate.cveId,
    productName: candidate.productName,
    headline: buildHeadline(candidate),
    priority: priorityLabel(candidate.score),
    score: candidate.score,
    confidence: candidate.confidenceLabel,
    relevance: candidate.relevance,
    matchedContext: {
      matchedOrgProduct: candidate.matchedTechnology?.product ?? null,
      matchedCveProduct: candidate.productName,
      matchMethod: candidate.matchMethod,
      matchConfidence: candidate.matchConfidence,
      exposure: candidate.matchedTechnology?.exposure ?? "not applicable",
      importance: candidate.matchedTechnology?.importance ?? "not applicable",
      installedVersion: candidate.matchedTechnology?.version ?? null,
      versionStatus: candidate.versionStatus,
    },
    evidence: {
      cvss: candidate.record.cvss,
      kev: candidate.record.kev,
      epss: candidate.record.epss,
    },
    scoreBreakdown: candidate.breakdown,
    why: buildWhy(candidate, profile),
    impact: buildImpact(candidate),
    nextAction: buildNextAction(candidate),
    sources: buildSources(candidate),
    caveats: buildCaveats(candidate),
  };
}
