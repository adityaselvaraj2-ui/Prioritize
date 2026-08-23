/**
 * The supplied challenge files are imported verbatim as raw text/JSON.
 * They are the single source of truth and are never modified.
 */
import vulnerabilitiesCsv from "./vulnerabilities.csv?raw";
import goldSetCsv from "./gold_set.csv?raw";
import profilesJsonRaw from "./profiles.json?raw";

export { vulnerabilitiesCsv, goldSetCsv, profilesJsonRaw };
