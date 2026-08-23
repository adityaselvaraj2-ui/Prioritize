# Personalised Vulnerability Triage

Offline, deterministic decision support that answers one question for a specific
organisation: **what should we fix first?**

It reads the supplied files only — `src/data/vulnerabilities.csv`,
`src/data/profiles.json`, `src/data/gold_set.csv` — and never performs live NVD /
CISA / EPSS lookups, scanning, probing or any offensive action. It is a
prioritisation and defensive-remediation-guidance tool.

## Architecture

```text
src/data/            supplied files, imported verbatim as raw text (never edited)
src/engine/          UI-independent engine — the public API is triage(profile, vulnerabilities)
  config.ts          every threshold, weight fallback, alias, modifier, factor
  identity.ts        product identity registry (canonical id, documented routes)
  validation.ts      structured data contracts (codes, severity, traceability)
  compare.ts         rank-gap explanations ("why is this not #1?")
  personalisation.ts same dataset across every profile, with reasons for differences
  types.ts           domain types + FieldState/DataAvailability model
  normalize.ts       conservative normalisation + safe number/boolean/version parsing
  loader.ts          CSV/JSON ingestion, schema validation (zod), dataset profiling
  matching.ts        product match tiers, vendor comparison, version status, confidence
  scoring.ts         deterministic score, bounded context, uncertainty adjustment
  triage.ts          pipeline, eligibility, dedupe, deterministic ranking, availability
  explain.ts         template explanations (no LLM, no invented facts)
  evaluation.ts      gold-set sanity check + negative test
src/components/triage UI presentation only
src/routes/index.tsx single-page experience
```

The engine is a pure function of `(profile, vulnerabilities)` with no browser or
React dependency, so it can move behind a server function later without touching
the ranking logic. No database or backend is introduced: the dataset is small and
the computation is deterministic client-side work.

## Pipeline

```text
ALL VULNERABILITIES → NORMALISATION → VENDOR MATCH → PRODUCT MATCH →
VERSION STATUS → CONFIDENCE → ELIGIBILITY → SCORING → RANKING → TOP 5
```

Nothing is silently dropped. Every record lands in exactly one bucket:
**Top 5**, **Needs verification**, or **Excluded / not relevant** (with a reason).

## Scoring

```text
score = (cvss/10 × w_cvss + kev × w_kev + epss × w_epss) × 100
        + exposure_modifier + importance_modifier
        − uncertainty_penalty            (clamped to 0..100)
```

- **Weights** come from the profile's `weight_modifiers`; they are normalised to
  sum to 1 for comparability and never replaced by universal weights. When a
  profile supplies none, a documented equal-weight fallback is used and flagged.
- **Context modifiers** (exposure, importance) are bounded to ±12 points in
  total, so context can never overturn strong evidence. A field that is not
  supplied contributes exactly 0 — exposure is never assumed.
- **Uncertainty penalty** = 12 × (1 − certainty) × risk-appetite factor.
  Certainty: HIGH 1.0, MEDIUM 0.8, LOW 0.5.
  Risk-appetite factors (configuration, not tuned to answers):
  zero-tolerance 1.00, low 0.85, moderate 0.70, high 0.55. A conservative
  organisation applies the full penalty to unverified evidence; a risk-tolerant
  one discounts it less harshly. Set `CONFIDENCE_CONFIG.applyRiskAppetite` to
  `false` to disable the feature entirely.
- **Priority labels** come from configured thresholds: Critical ≥ 80, High ≥ 60,
  Medium ≥ 40, otherwise Low. Items whose relevance is `NEEDS_VERIFICATION` are
  displayed as "Needs verification".
- **Tie-breakers** (deterministic, never random): known-exploited, EPSS, CVSS,
  confidence, match confidence, CVE ID, product name.

## Matching

| Tier | Meaning | Confidence | Eligibility |
| --- | --- | --- | --- |
| `EXACT_MATCH` | normalised product (plus vendor when both sides supply one) | 1.00 | fully eligible |
| `DOCUMENTED_ALIAS` | alias listed explicitly in `config.ts` | 0.85 | eligible, lower confidence |
| `UNCERTAIN_MATCH` | controlled token-subset relationship | 0.60 | routed to Needs verification |
| `CANONICAL_ID_MATCH` | both names resolve to one registry identity via a documented route | 0.90 | fully eligible |
| `NO_MATCH` | no defensible relationship | 0 | excluded with a reason |

Every match records its evidence — original name, normalised name, the route
taken (exact, configured alias, registry canonical id, token subset) and the
registry's documented reason — and the UI shows it under "How the product was
matched".

No fuzzy string distance is used. A vendor is compared only when both the record
and the profile supply one; a conflict removes the candidate from scope.

## Version logic

`AFFECTED`, `NOT_AFFECTED`, `NEEDS_VERIFICATION`, `VERSION_NOT_SUPPLIED`,
`NOT_APPLICABLE`. The supplied dataset has no affected-version columns, so real
records resolve to `VERSION_NOT_SUPPLIED`: the item is neither assumed affected
nor assumed safe, and the UI says so. If an unseen profile or dataset supplies
versions or ranges, the same code compares them automatically.

## Confidence vs priority

They are separate and both reported. Priority = "how urgent for this
organisation". Confidence = "how certain that this applies to you", derived from
match tier, version status and missing signals, with its reasons listed.

## Data contracts

All input is untrusted. `validation.ts` reports structured issues with a stable
code (`MISSING_REQUIRED_COLUMN`, `MISSING_IDENTITY`, `MALFORMED_ROW`,
`INVALID_CVSS`, `INVALID_EPSS`, `INVALID_KEV`, `DUPLICATE_RECORD`,
`INVALID_PROFILE`, `INVALID_WEIGHTS`, `UNKNOWN_RISK_APPETITE`, `EMPTY_PROFILE`,
`UNKNOWN_PROFILE_FIELD`, `INVALID_JSON`), a severity and the offending
record/field. A bad value is either rejected with a reason or conservatively
treated as NOT SUPPLIED — never guessed — so one malformed record cannot corrupt
ranking or crash the app. The **Data quality** tab renders the whole report.

## Explainability extras

- **Rank gap** — every ranked item below #1 shows why, component by component
  (CVSS, KEV, EPSS, exposure, importance, uncertainty), assembled only from
  actual score output. Ties state that the documented tie-breakers decided order.
- **Personalisation proof** — the identical dataset is ranked for every supplied
  organisation side by side, with the reason each difference occurs (weights,
  scope, risk appetite) and an explicit verdict when two orderings coincide.

## Data honesty

Every contextual field carries `{ value, status, source, reason }` with a status
of `AVAILABLE`, `NOT_SUPPLIED`, `UNKNOWN`, `INFERRED` or `NEEDS_VERIFICATION`.
Importance derived from `critical_products` is marked `INFERRED` with its reason
— it is never presented as an explicit profile statement. The organisation
header shows a data-availability panel so nobody assumes the system knows more
than it does.

## Validation

- **Gold-set sanity check** (`evaluateGoldSet`) runs the real algorithm against
  the gold records and reports top-1 agreement, top-3/top-5 overlap, mean
  reciprocal rank, Spearman ρ and pairwise agreement. The gold records are
  separate from the primary dataset, so this is labelled a sanity check on
  ranking direction — not an accuracy figure. No gold CVE ID, product or rank
  appears anywhere in production logic. Gold columns are mapped to profiles
  through explicit configuration → org_id → sector token → name token; an
  unmappable column is reported as "mapping unavailable" rather than guessed.
- **Negative test** (`runNegativeTest`) finds the highest-CVSS record whose
  product the organisation does not use and asserts it is excluded, not ranked.
- **Profile D** — upload any unseen profile JSON in the UI. No code path
  references an organisation name, sector or ID.

Run everything: `bunx vitest run` (87 tests covering data loading, malformed
input, matching tiers, version statuses, scoring signals, weights, context
bounds, risk-appetite direction, determinism, dedupe, tie-breaking, invariants,
generalisation, gold sanity check, negative test, explanation completeness,
product identity registry, data-contract codes, rank-gap arithmetic,
personalisation determinism and scoring sensitivity/monotonicity).

## Known limitations

- The dataset supplies no versions, ranges, exposure, vendors or services, so
  version applicability and reachability cannot be confirmed for any record —
  those items appear as unverified rather than resolved.
- Confidence for real records therefore tops out at MEDIUM.
- Aliases are a small, hand-audited list; a genuinely new naming variant will
  fall to `UNCERTAIN_MATCH` (visible in Needs verification) rather than match.
- Gold-set metrics are computed on five gold records; they indicate direction,
  not statistical accuracy.
- Impact statements are deliberately generic because the dataset contains no
  exploit or impact detail.
- Weight normalisation changes absolute scores when a profile's weights do not
  sum to 1; relative ranking within an organisation is unaffected.
