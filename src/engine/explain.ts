/**
 * Deterministic explanation engine. Every sentence is derived from validated
 * record/profile facts using templates. Nothing is generated speculatively and
 * no LLM is used, so explanations can never invent evidence.
 */
import type {
  Candidate,
  FieldState,
  OrganisationProfile,
  TriageResultItem,
} from "./types";
import { hasValue } from "./types";
import { priorityLabel } from "./scoring";
import { explainRankGap } from "./compare";

/* ------------------------------------------------------- plain language --- */

export function plainCvss(value: number | null): string {
  return value === null ? "Not supplied" : `${value} / 10`;
}

export function plainKev(value: boolean | null): string {
  if (value === null) return "Not supplied";
  return value ? "Known exploited: Yes" : "Known exploited: No";
}

/** EPSS is a probability in the supplied data, so a percentage is faithful. */
export function plainEpss(value: number | null): string {
  if (value === null) return "Not supplied";
  const pct = value * 100;
  return `${pct < 1 ? pct.toFixed(2) : pct.toFixed(0)}% chance of exploitation activity`;
}

function fieldText(field: FieldState<string>): string {
  if (hasValue(field)) return field.value ?? "";
  return field.status === "NOT_SUPPLIED" ? "Not supplied" : field.status.replace(/_/g, " ");
}

/** Consequence-first headline: the CVE ID is never the headline. */
export function buildHeadline(candidate: Candidate): string {
  const parts: string[] = [];
  if (candidate.record.kev === true) parts.push("Known-exploited vulnerability");
  else if ((candidate.record.epss ?? 0) >= 0.5)
    parts.push("Vulnerability with high exploitation likelihood");
  else if ((candidate.record.cvss ?? 0) >= 9) parts.push("Critical-severity vulnerability");
  else parts.push("Vulnerability");

  const tech = candidate.matchedTechnology;
  if (!tech) {
    parts.push(
      `affecting ${candidate.productName} — a product not listed in this organisation's profile`,
    );
    return parts.join(" ");
  }
  const exposureWord = hasValue(tech.exposure) ? `${tech.exposure.value} ` : "";
  const importanceWord = tech.importance.value === "critical" ? "business-critical " : "";
  parts.push(`affecting the ${exposureWord}${importanceWord}${tech.product}`);
  return parts.join(" ");
}

export function buildWhy(candidate: Candidate, profile: OrganisationProfile): string[] {
  const why: string[] = [];
  const r = candidate.record;
  const tech = candidate.matchedTechnology;

  if (tech) {
    why.push(
      `Your organisation uses "${tech.product}", which the dataset lists as affected as "${r.productName}" (match tier ${candidate.matchTier.replace(/_/g, " ").toLowerCase()}, confidence ${candidate.matchConfidence}).`,
    );
    if (tech.importance.value === "critical")
      why.push(
        `Importance "critical" — ${tech.importance.status === "INFERRED" ? `inferred because the ${tech.importance.reason}` : `stated by the profile (${tech.importance.source})`}.`,
      );
    if (hasValue(tech.exposure))
      why.push(`The profile records the asset exposure as "${tech.exposure.value}".`);
  } else {
    why.push(
      `"${r.productName}" is not present in this organisation's profile, so it is out of scope for prioritisation.`,
    );
  }

  if (r.kev === true)
    why.push(
      `Known exploited: Yes (CISA KEV in the supplied dataset), weighted ${(profile.weights.kev * 100).toFixed(0)}% for this organisation.`,
    );
  else if (r.kev === false) why.push("Known exploited: No, according to the supplied dataset.");
  else why.push("Known exploited: not supplied — this signal contributes nothing.");

  if (r.epss !== null)
    why.push(
      `EPSS ${plainEpss(r.epss)} (raw value ${r.epss}), weighted ${(profile.weights.epss * 100).toFixed(0)}%.`,
    );
  if (r.cvss !== null)
    why.push(
      `CVSS base score ${r.cvss}/10, weighted ${(profile.weights.cvss * 100).toFixed(0)}%.`,
    );

  why.push(candidate.versionExplanation);
  why.push(
    `Priority score ${candidate.score}/100 (how urgent). Confidence ${candidate.confidenceLabel} (how certain that it applies) — the two are reported separately.`,
  );
  return why;
}

/** Impact wording stays strictly within what the supplied evidence supports. */
export function buildImpact(candidate: Candidate): string {
  const tech = candidate.matchedTechnology;
  const target = tech ? tech.product : candidate.productName;
  const service = tech && hasValue(tech.service) ? ` (${tech.service.value})` : "";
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

  if (tech?.importance.value === "critical")
    sentences.push("This product is treated as critical to the organisation's operations.");
  sentences.push(
    "The supplied dataset contains no exploit detail or impact description, so no more specific consequence is claimed.",
  );
  return sentences.join(" ");
}

/** WHAT WE KNOW / WHAT WE DON'T KNOW / WHAT TO VERIFY. */
export function buildKnowledge(candidate: Candidate): {
  know: string[];
  dontKnow: string[];
  verify: string[];
} {
  const r = candidate.record;
  const tech = candidate.matchedTechnology;
  const know: string[] = [];
  const dontKnow: string[] = [];
  const verify: string[] = [];

  if (tech)
    know.push(
      `The affected product name matches the organisation product "${tech.product}" (${candidate.matchTier.replace(/_/g, " ").toLowerCase()}).`,
    );
  if (r.cvss !== null) know.push(`CVSS base score ${r.cvss}/10.`);
  if (r.kev !== null) know.push(plainKev(r.kev) + ".");
  if (r.epss !== null) know.push(`EPSS: ${plainEpss(r.epss)}.`);
  if (tech && hasValue(tech.exposure)) know.push(`Exposure: ${tech.exposure.value}.`);
  if (tech && hasValue(tech.version)) know.push(`Installed version: ${tech.version.value}.`);

  if (candidate.matchTier === "UNCERTAIN_MATCH") {
    dontKnow.push("Whether the matched product is genuinely the same product.");
    verify.push("Confirm the product identity with the system owner before scheduling work.");
  }
  if (candidate.versionStatus === "VERSION_NOT_SUPPLIED") {
    dontKnow.push(
      "Whether the deployed version is affected: the dataset supplies no affected-version range.",
    );
    verify.push(
      `Check the vendor advisory for ${tech?.product ?? candidate.productName} and compare it against the deployed version.`,
    );
  }
  if (candidate.versionStatus === "NEEDS_VERIFICATION") {
    dontKnow.push("Whether the deployed version falls inside the affected range.");
    verify.push("Record the installed version for this product in the asset inventory.");
  }
  if (tech && !hasValue(tech.exposure)) {
    dontKnow.push("Whether the asset is internet-facing: exposure is not supplied.");
    verify.push("Record the asset's network exposure and owner.");
  }
  if (r.cvss === null) dontKnow.push("CVSS severity is not supplied for this record.");
  if (r.kev === null) dontKnow.push("Known-exploited status is not supplied for this record.");
  if (r.epss === null) dontKnow.push("EPSS likelihood is not supplied for this record.");
  if (tech?.importance.status === "INFERRED")
    dontKnow.push(
      "Importance is inferred from critical_products, not explicitly stated by the profile.",
    );

  if (verify.length === 0)
    verify.push("No open verification item: the supplied evidence is complete for this record.");
  return { know, dontKnow, verify };
}

export function buildNextAction(candidate: Candidate): string[] {
  const actions: string[] = [];
  const tech = candidate.matchedTechnology;
  const target = tech?.product ?? candidate.productName;

  if (
    candidate.versionStatus === "VERSION_NOT_SUPPLIED" ||
    candidate.versionStatus === "NEEDS_VERIFICATION"
  ) {
    actions.push(
      `Confirm which version of ${target} is deployed and whether the affected component is in use.`,
    );
  }
  if (candidate.matchTier === "UNCERTAIN_MATCH") {
    actions.push(
      "Confirm the product identity with the system owner before scheduling remediation (the product name match is not exact).",
    );
  }
  actions.push(
    candidate.record.kev === true
      ? "Treat as a priority remediation item: review the vendor's security advisory and apply the vendor-supplied update through normal change management."
      : "Review the vendor's remediation guidance and schedule the vendor-supplied update through normal change management.",
  );
  if (tech && !hasValue(tech.exposure)) {
    actions.push(
      "Record the asset's network exposure and owner so future triage can account for reachability.",
    );
  }
  actions.push("Escalate to the responsible system owner and track to closure.");
  return actions;
}

export function buildSources(candidate: Candidate): { label: string; value: string }[] {
  const r = candidate.record;
  const sources: { label: string; value: string }[] = [
    { label: "CVE ID", value: r.cveId },
    {
      label: "Dataset rows",
      value: `vulnerabilities.csv row${candidate.mergedFromRows.length > 1 ? "s" : ""} ${candidate.mergedFromRows.join(", ")}`,
    },
    {
      label: "Supplied fields",
      value: Object.entries(r.original)
        .filter(([key]) => key !== "__malformed")
        .map(([key, value]) => `${key}=${value || "(empty)"}`)
        .join(", "),
    },
  ];
  if (candidate.matchedTechnology)
    sources.push({
      label: "Profile field",
      value: `${candidate.matchedTechnology.product} (source: ${candidate.matchedTechnology.sourceField})`,
    });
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
  if (candidate.versionStatus === "VERSION_NOT_SUPPLIED")
    caveats.push(
      "Version applicability could not be confirmed because version information is not supplied.",
    );
  if (candidate.versionStatus === "NEEDS_VERIFICATION")
    caveats.push("Version could not be safely verified.");
  if (candidate.matchTier === "UNCERTAIN_MATCH")
    caveats.push("Product match is uncertain; treated as a lower-confidence candidate.");
  if (candidate.matchTier === "DOCUMENTED_ALIAS")
    caveats.push("Product matched through a documented alias rather than an exact name.");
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
  leader: Candidate | null = null,
): TriageResultItem {
  const knowledge = buildKnowledge(candidate);
  const priority = priorityLabel(candidate.score);
  const notApplicable = (source: string) =>
    ({ value: null, status: "NOT_SUPPLIED", source }) as FieldState<string>;

  return {
    rank,
    cveId: candidate.cveId,
    productName: candidate.productName,
    headline: buildHeadline(candidate),
    priority,
    priorityDisplay: candidate.relevance === "NEEDS_VERIFICATION" ? "Needs verification" : priority,
    score: candidate.score,
    confidence: candidate.confidenceLabel,
    confidenceReasons: candidate.confidenceReasons,
    relevance: candidate.relevance,
    matchedContext: {
      matchedOrgProduct: candidate.matchedTechnology?.product ?? null,
      matchedCveProduct: candidate.productName,
      matchTier: candidate.matchTier,
      matchMethod: candidate.matchMethod,
      matchConfidence: candidate.matchConfidence,
      vendorComparison: candidate.vendorComparison,
      exposure: candidate.matchedTechnology?.exposure ?? notApplicable("not applicable"),
      importance: candidate.matchedTechnology?.importance ?? notApplicable("not applicable"),
      installedVersion: candidate.matchedTechnology?.version ?? notApplicable("not applicable"),
      versionStatus: candidate.versionStatus,
    },
    evidence: {
      cvss: candidate.record.cvss,
      kev: candidate.record.kev,
      epss: candidate.record.epss,
      plain: {
        cvss: plainCvss(candidate.record.cvss),
        kev: plainKev(candidate.record.kev),
        epss: plainEpss(candidate.record.epss),
      },
    },
    scoreBreakdown: candidate.breakdown,
    why: buildWhy(candidate, profile),
    impact: buildImpact(candidate),
    whatWeKnow: knowledge.know,
    whatWeDontKnow: knowledge.dontKnow,
    whatToVerify: knowledge.verify,
    nextAction: buildNextAction(candidate),
    sources: buildSources(candidate),
    caveats: buildCaveats(candidate),
    rankGap: leader ? explainRankGap(candidate, leader) : null,
    matchEvidence: candidate.matchEvidence,
  };
}

export { fieldText };
