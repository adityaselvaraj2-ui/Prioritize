/**
 * Loads and caches the supplied offline dataset exactly once.
 * No network calls, no live NVD/CISA/EPSS/paid API dependency.
 */
import { goldSetCsv, profilesJsonRaw, vulnerabilitiesCsv } from "@/data";
import { loadProfiles, loadVulnerabilities, type DatasetLoadResult } from "./loader";
import type { OrganisationProfile } from "./types";

let cache:
  | {
      dataset: DatasetLoadResult;
      profiles: OrganisationProfile[];
      profileErrors: string[];
      goldCsv: string;
    }
  | null = null;

export function getSuppliedData() {
  if (cache) return cache;
  const dataset = loadVulnerabilities(vulnerabilitiesCsv);
  let parsedProfiles: unknown = null;
  const profileErrors: string[] = [];
  try {
    parsedProfiles = JSON.parse(profilesJsonRaw);
  } catch (error) {
    profileErrors.push(`profiles.json is not valid JSON: ${(error as Error).message}`);
  }
  const loaded = parsedProfiles ? loadProfiles(parsedProfiles) : { profiles: [], errors: [] };
  cache = {
    dataset,
    profiles: loaded.profiles,
    profileErrors: [...profileErrors, ...loaded.errors],
    goldCsv: goldSetCsv,
  };
  return cache;
}

/** Parse an uploaded/unseen profile file (e.g. Profile D) with the same schema. */
export function parseProfileInput(text: string) {
  try {
    return { ...loadProfiles(JSON.parse(text)), parseError: null as string | null };
  } catch (error) {
    return { profiles: [], errors: [], parseError: `Invalid JSON: ${(error as Error).message}` };
  }
}
