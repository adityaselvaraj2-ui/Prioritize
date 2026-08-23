/**
 * Loads and caches the supplied offline dataset exactly once.
 * No network calls, no live NVD/CISA/EPSS/paid API dependency.
 */
import { goldSetCsv, profilesJsonRaw, vulnerabilitiesCsv } from "@/data";
import { loadProfiles, loadVulnerabilities, type DatasetLoadResult } from "./loader";
import type { OrganisationProfile } from "./types";
import { issue, summariseIssues, type ValidationReport } from "./validation";

let cache:
  | {
      dataset: DatasetLoadResult;
      profiles: OrganisationProfile[];
      profileErrors: string[];
      profileValidation: ValidationReport;
      goldCsv: string;
    }
  | null = null;

export function getSuppliedData() {
  if (cache) return cache;
  const dataset = loadVulnerabilities(vulnerabilitiesCsv);
  let parsedProfiles: unknown = null;
  const parseIssues = [];
  try {
    parsedProfiles = JSON.parse(profilesJsonRaw);
  } catch (error) {
    parseIssues.push(
      issue("INVALID_JSON", "ERROR", `profiles.json is not valid JSON: ${(error as Error).message}`, {
        record: "profiles.json",
      }),
    );
  }
  const loaded = parsedProfiles
    ? loadProfiles(parsedProfiles)
    : { profiles: [], errors: [], validation: summariseIssues([]) };
  const profileValidation = summariseIssues([...parseIssues, ...loaded.validation.issues]);
  cache = {
    dataset,
    profiles: loaded.profiles,
    profileErrors: profileValidation.issues.map((i) => i.message),
    profileValidation,
    goldCsv: goldSetCsv,
  };
  return cache;
}

/** Parse an uploaded/unseen profile file (e.g. Profile D) with the same schema. */
export function parseProfileInput(text: string) {
  try {
    return { ...loadProfiles(JSON.parse(text)), parseError: null as string | null };
  } catch (error) {
    return {
      profiles: [],
      errors: [],
      validation: summariseIssues([]),
      parseError: `Invalid JSON: ${(error as Error).message}`,
    };
  }
}
