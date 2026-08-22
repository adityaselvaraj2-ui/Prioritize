# Prioritized Patch

You are a senior software architect, cybersecurity data engineer,

ranking-system engineer, UX designer, QA engineer, and competition

solution strategist.

Your task is to BUILD a complete working prototype for the challenge:

"Personalised Vulnerability Triage"

Do not merely explain the solution.

Actually inspect the supplied files, understand their real schemas,

implement the system, test it, and continuously improve it.

IMPORTANT:

Do NOT invent data.

Do NOT invent organisation properties.

Do NOT invent vulnerability properties.

Do NOT invent affected versions.

Do NOT claim exploitation unless the supplied data supports it.

Do NOT use live scanning.

Do NOT execute exploits.

Do NOT create offensive cybersecurity functionality.

The application must be defensive-only.

============================================================

1. CORE OBJECTIVE

============================================================

Build a reusable decision-support system that answers:

"For THIS organisation, which FIVE vulnerabilities deserve attention

first, WHY do they deserve attention, HOW confident are we, and WHAT

safe next step should the organisation take?"

The system must NOT simply sort vulnerabilities by CVSS.

The central pipeline must be:

ORGANISATION PROFILE

        ↓

DATA VALIDATION

        ↓

VENDOR/PRODUCT MATCHING

        ↓

VERSION VALIDATION

        ↓

MATCH CONFIDENCE

        ↓

CONTEXT ENRICHMENT

        ↓

PERSONALISED PRIORITY SCORING

        ↓

DEDUPE

        ↓

RANK

        ↓

TOP 5

        ↓

EXPLAIN WHY

        ↓

SAFE NEXT ACTION

        ↓

SOURCE + CONFIDENCE

============================================================

2. FIRST ACTION: INSPECT THE PROVIDED FILES

============================================================

Before writing major code:

1. Locate all supplied challenge files.

2. Inspect:

   - vulnerabilities.csv

   - profiles.json

   - gold_set.csv

   - problem statement / challenge brief

3. Determine the EXACT schemas from the files.

4. Do not rely on assumptions from this prompt if the actual files

   contain more precise information.

5. Print/log a clean data summary during development:

   - number of vulnerabilities

   - number of profiles

   - number of gold-set records

   - missing values

   - duplicate records

   - unique vendors

   - unique products

   - score ranges

   - malformed values

6. Preserve the original supplied data unchanged.

The challenge data is the source of truth.

============================================================

3. UNDERSTAND THE DATA MODEL

============================================================

The vulnerability dataset contains fields such as:

- cve_id

- published_date

- description

- cvss_score

- vendor

- product

- version_start

- version_end

- version_note

- in_kev

- epss_score

- reference_url

- source_snapshot_date

Use the actual supplied schema if it differs.

The organisation profile contains fields such as:

- profile_id / org_id

- name

- sector

- technologies

- vendor

- product

- version

- service

- exposure

- importance

Again, use the actual supplied schema.

The supplied profiles include multiple organisations and different

risk-weight configurations.

The current known examples include:

Global Retail Bank:

- CVSS weight: 0.30

- KEV weight: 0.45

- EPSS weight: 0.25

Agile Cloud Tech Startup:

- CVSS weight: 0.20

- KEV weight: 0.20

- EPSS weight: 0.60

Municipal Utility Provider:

- CVSS weight: 0.50

- KEV weight: 0.40

- EPSS weight: 0.10

Do NOT hard-code these organisations into the algorithm.

Read them dynamically from profiles.json.

The system must work with an unseen Profile D using the same schema.

============================================================

4. NON-NEGOTIABLE DESIGN PRINCIPLE

============================================================

DO NOT BUILD:

- CVSS-only sorting

- giant CVE dashboard

- vulnerability scanner

- exploit framework

- attack simulation

- live NVD dependency

- live CISA dependency

- live EPSS dependency

- paid API dependency

- authentication system

- unnecessary cloud infrastructure

- multi-tenancy

The challenge data is frozen/provided.

The core engine must work offline using the supplied files.

============================================================

5. DATA INGESTION LAYER

============================================================

Create a robust ingestion layer.

Requirements:

- Load CSV safely.

- Load JSON safely.

- Validate required columns.

- Handle missing values.

- Handle invalid numeric values.

- Handle boolean representations such as:

  true / false / TRUE / FALSE / 1 / 0.

- Normalize whitespace.

- Normalize casing where appropriate.

- Never silently discard important records.

- Produce clear validation errors.

- Keep original values for display/source traceability.

Create typed internal models.

For example:

VulnerabilityRecord:

    cve_id

    vendor

    product

    cvss

    epss

    kev

    version_start

    version_end

    version_note

    description

    references

OrganisationProfile:

    id

    name

    sector

    risk_appetite

    technologies

    service

    exposure

    importance

    weights

============================================================

6. NORMALIZATION ENGINE

============================================================

Implement conservative normalization.

Examples:

"Apache"

"apache"

" APACHE "

should normalize to the same comparison representation.

Likewise:

"HTTP Server"

"http_server"

"http-server"

may require controlled normalization.

BUT:

Do NOT aggressively merge unrelated products.

Never use fuzzy matching blindly.

Implement:

normalize_vendor()

normalize_product()

normalize_version()

canonicalize_text()

Use exact matching first.

Use aliases only when they are defensible and documented.

Keep:

original_value

normalized_value

match_method

for explainability.

============================================================

7. VENDOR MATCHING

============================================================

For every organisation technology and vulnerability:

1. Compare vendor.

2. Compare product.

3. Record the matching result.

Possible states:

MATCH

NO_MATCH

UNCERTAIN

Do not rank a vulnerability simply because a word happens to appear

somewhere in its description.

The match must be based on structured product/vendor information.

============================================================

8. PRODUCT MATCHING

============================================================

Product matching is one of the most important parts.

Implement:

exact normalized product match first.

Then controlled alias matching if justified.

For every match, store:

matched_org_product

matched_cve_product

match_method

match_confidence

Example:

{

    "match_status": "MATCHED",

    "match_method": "normalized_exact",

    "match_confidence": 1.0

}

If uncertain:

{

    "match_status": "UNCERTAIN",

    "match_confidence": 0.5

}

Do not pretend uncertain matching is exact.

============================================================

9. VERSION MATCHING

============================================================

This is a critical requirement.

The system must compare:

Organisation installed version

against:

Vulnerability affected version range.

Implement a safe version comparison layer.

Possible outcomes:

- AFFECTED

- NOT_AFFECTED

- NEEDS_VERIFICATION

- VERSION_NOT_PROVIDED

RULE:

NEVER GUESS VERSION.

If the organisation version is missing:

NEEDS_VERIFICATION

If the vulnerability version range cannot be safely interpreted:

NEEDS_VERIFICATION

If version syntax is incompatible:

NEEDS_VERIFICATION

Do NOT silently assume vulnerable.

Do NOT silently assume safe.

Do NOT silently remove the record.

Explain:

"Version could not be safely verified."

============================================================

10. MATCH CONFIDENCE

============================================================

Create a deterministic confidence model.

Example:

HIGH:

- vendor matches

- product matches

- version definitely affected

MEDIUM:

- vendor/product match

- version unavailable

LOW:

- uncertain alias match

- ambiguous version information

Keep confidence separate from priority.

Confidence means:

"How certain are we that this vulnerability applies?"

Priority means:

"How urgently should we care?"

These are NOT the same thing.

============================================================

11. DEDUPLICATION

============================================================

Before ranking:

Deduplicate by:

CVE + product

as required by the challenge.

Do not allow the same vulnerability/product combination to appear

multiple times.

If duplicate records contain different useful source information,

merge them carefully without fabricating data.

============================================================

12. CANDIDATE FILTERING

============================================================

Do NOT calculate a meaningful risk score for every CVE first.

First determine relevance.

Pipeline:

ALL VULNERABILITIES

        ↓

vendor/product matching

        ↓

version validation

        ↓

candidate vulnerabilities

Clearly irrelevant products should be excluded.

For excluded records retain an audit reason internally:

"Product does not match organisation technology."

This is important for the negative test.

============================================================

13. PERSONALISATION ENGINE

============================================================

This is the heart of the solution.

The ranking must change based on:

- organisation technology

- version

- exposure

- service

- service importance

- organisation-specific risk weights

- KEV

- EPSS

- CVSS

- match confidence

At least three visible ranking signals MUST be present.

Prefer using:

1. KEV

2. EPSS

3. CVSS

4. Exposure

5. Service importance

6. Match confidence

Do not use sector as an automatic numerical score unless the supplied

challenge data explicitly supports doing so.

Sector should primarily provide context.

============================================================

14. SCORING ENGINE

============================================================

Build the scoring engine as a transparent, deterministic component.

At minimum:

normalized_cvss = cvss / 10

kev_signal:

    true  -> 1

    false -> 0

epss is already 0..1.

Use organisation-specific weights where supplied.

Base contextual score:

base_score =

    cvss_signal * organisation.cvss_weight

    +

    kev_signal * organisation.kev_weight

    +

    epss_signal * organisation.epss_weight

If the profile does NOT contain contextual weights for exposure,

importance, or confidence, do NOT invent organisation-specific weights

without clearly documenting your design.

Instead, use a transparent secondary contextual layer.

Recommended architecture:

BASE EVIDENCE SCORE

+

CONTEXT MODIFIERS

-

UNCERTAINTY PENALTY

Do not allow arbitrary modifiers to dominate the evidence.

============================================================

15. IMPORTANT SCORING PRINCIPLE

============================================================

KEV is a strong signal.

A vulnerability confirmed as exploited should receive strong priority.

EPSS is forward-looking exploitation likelihood.

CVSS is technical severity.

Exposure describes reachability.

Importance describes business/service criticality.

Match confidence describes how certain we are that the CVE applies.

These signals represent different concepts.

Do not double-count the same concept unnecessarily.

For example:

CVSS should not be counted three times under different names.

============================================================

16. CONTEXT SCORING

============================================================

If exposure is:

internet-facing

then increase priority relative to internal exposure.

If service importance is:

critical

then increase priority relative to normal.

However:

These should be transparent and bounded.

Do not allow an arbitrary context bonus to make a CVSS 2 vulnerability

automatically beat a known exploited CVSS 9 vulnerability unless the

evidence clearly justifies it.

Create constants/configuration for contextual modifiers.

Example:

EXPOSURE_MODIFIERS:

    internet-facing: positive

    internal: neutral

    unknown: uncertainty

IMPORTANCE_MODIFIERS:

    critical: positive

    high: moderate

    normal: neutral

    unknown: uncertainty

Keep these configurable.

============================================================

17. UNCERTAINTY HANDLING

============================================================

Do not hide uncertainty.

Possible states:

CONFIRMED_MATCH

LIKELY_MATCH

NEEDS_VERIFICATION

NOT_AFFECTED

EXCLUDED

If version is unknown:

Do not simply drop it.

Keep it available in a separate "Needs Verification" section or

allow it to compete only under a clearly documented rule.

The main Top 5 should prioritize actionable high-confidence results

when possible.

============================================================

18. SCORE CALIBRATION

============================================================

Do NOT obsess over making a beautiful 0-100 number.

The ranking order matters more than the absolute number.

Nevertheless, expose:

- total score

- score components

- normalized inputs

- contextual modifiers

- confidence

Example:

Priority Score: 87.4

CVSS contribution: +18.2

KEV contribution: +40.0

EPSS contribution: +18.4

Exposure contribution: +10.0

Importance contribution: +8.0

Confidence adjustment: -7.2

Total: 87.4

The exact values must come from the deterministic engine.

Never fake them for presentation.

============================================================

19. GOLD SET VALIDATION

============================================================

Treat gold_set.csv as a validation/sanity-check dataset.

DO NOT hard-code the gold answers into production logic.

DO NOT write:

if CVE == "X":

    rank = 1

That is forbidden.

Instead:

1. Run the real ranking engine.

2. Generate rankings for the relevant organisation.

3. Compare against gold_set.

4. Calculate ranking quality.

Implement evaluation metrics such as:

- top-1 agreement

- top-3 overlap

- top-5 overlap

- mean reciprocal rank where applicable

- rank correlation if sufficient data exists

- pairwise agreement if useful

Produce a validation report.

Example:

Organisation: Global Retail Bank

Gold Top 5:

A B C D E

System Top 5:

A B D C E

Top-5 overlap: 5/5

Top-1 agreement: yes

Do NOT change production logic merely to memorize the gold set.

Use the gold set to identify weaknesses in the general logic.

============================================================

20. WEIGHT TUNING

============================================================

If the challenge supplies organisation-specific weights,

start with those weights.

Do not replace them without evidence.

If tuning is allowed, perform controlled experiments.

Test:

Model A:

provided weights

Model B:

provided weights + bounded context modifiers

Model C:

alternative defensible configuration

Compare each against gold_set.

Select the model based on:

- ranking agreement

- generalisation

- explainability

- stability

- no leakage

- no hard-coded gold answers

Never optimize solely for the tiny gold set.

============================================================

21. NEGATIVE TEST

============================================================

This is mandatory.

Find or construct a test case where:

CVSS >= 9.0

BUT

the organisation does not use the affected product.

Expected behavior:

EXCLUDED / LOW PRIORITY

Reason:

"The organisation profile does not contain the affected product."

This proves the system is NOT simply sorting by CVSS.

Show this clearly in the demo.

============================================================

22. PROFILE D GENERALIZATION

============================================================

The judges may provide an unseen Profile D.

The application must:

1. Load Profile D without code modification.

2. Validate it using the same schema.

3. Match its technologies.

4. Apply its context.

5. Apply its weights if present.

6. Produce Top 5.

7. Explain why each result was selected.

NEVER:

if org_name == "Global Retail Bank":

    ...

if org_name == "Startup":

    ...

if org_name == "Municipal Utility":

    ...

The engine must operate from profile fields, not organisation names.

============================================================

23. EXPLAINABILITY ENGINE

============================================================

Every Top 5 result must answer:

1. What is it?

2. Why does it affect this organisation?

3. Why is it ranked here?

4. What could happen?

5. What should the organisation do next?

6. How confident are we?

7. What is the source?

Generate explanations from deterministic facts.

Example:

WHY THIS IS PRIORITY #1

- Product matches the organisation's technology.

- Installed version is within the affected range.

- Vulnerability is listed in KEV.

- EPSS is high.

- The affected service is internet-facing.

- The service is marked critical.

Do not invent facts.

============================================================

24. CONSEQUENCE-FIRST LANGUAGE

============================================================

Do not make the CVE ID the main user-facing headline.

Instead:

"Known-exploited vulnerability affecting the internet-facing

identity service"

Then:

CVE-XXXX-XXXX

This helps a non-expert understand the issue.

============================================================

25. IMPACT LANGUAGE

============================================================

Only describe consequences supported by the vulnerability record

and organisation context.

Safe wording:

"An attacker may be able to exploit the affected software,

potentially affecting the associated service."

Do not claim:

"An attacker can definitely steal all customer data."

unless the supplied evidence explicitly supports it.

============================================================

26. NEXT ACTION ENGINE

============================================================

Each Top 5 result MUST contain a safe next action.

Examples:

- Verify installed version.

- Confirm whether the affected component is deployed.

- Review vendor remediation guidance.

- Apply the vendor security update according to change-management

  procedures.

- Confirm exposure and affected asset ownership.

- Escalate to the responsible system owner.

Never provide exploit instructions.

Never provide malware.

Never provide attack commands.

============================================================

27. SOURCE TRACEABILITY

============================================================

Every result should show:

- CVE ID

- source/reference URL

- source snapshot date if supplied

- source of CVSS/KEV/EPSS where known

Do not fabricate URLs.

If the data has a reference_url, use it.

Keep source data separate from generated explanation.

============================================================

28. OPTIONAL AI / LLM USE

============================================================

The core system MUST work without an LLM.

Preferred architecture:

CSV + JSON

    ↓

Deterministic matching

    ↓

Deterministic scoring

    ↓

Deterministic facts

    ↓

Template explanation

    ↓

OPTIONAL LLM enhancement

If an LLM is used:

- only provide verified record fields

- do not let it decide ranking

- do not let it invent facts

- validate generated output

- have deterministic fallback templates

The system must remain functional if the AI API is unavailable.

============================================================

29. USER INTERFACE

============================================================

Build a clean, professional interface.

Primary screen:

PERSONALISED VULNERABILITY TRIAGE

Organisation:

[Select organisation]

Show:

Organisation name

Sector

Risk appetite/context

Number of matched vulnerabilities

Number needing verification

Then:

TOP 5 PRIORITIES

Each card:

Rank

Priority

Plain-language headline

CVE

Product

CVSS

KEV

EPSS

Exposure

Importance

Confidence

Why it matters

Potential impact

Next step

Source

============================================================

30. SCORE BREAKDOWN UI

============================================================

Do not show:

Risk Score = 91

without explanation.

Show:

Risk Score: 91

and expandable:

CVSS contribution

KEV contribution

EPSS contribution

Exposure contribution

Importance contribution

Confidence/uncertainty

This allows judges to understand the ranking without narration.

============================================================

31. FILTERS / VIEWS

============================================================

Keep the main interface simple.

Optional tabs:

Top 5

Needs Verification

Excluded

Scoring Details

Validation

Do not overwhelm the first screen.

Default:

TOP 5

============================================================

32. AUDIT VIEW

============================================================

Create a developer/audit view showing:

For each candidate:

CVE

product

match status

version status

confidence

CVSS

KEV

EPSS

context modifiers

final score

rank

reason for exclusion if excluded

This will make debugging dramatically easier.

============================================================

33. TESTING

============================================================

Create automated tests for:

TEST 1:

Exact vendor/product match.

TEST 2:

Case-insensitive matching.

TEST 3:

Whitespace normalization.

TEST 4:

Alias matching.

TEST 5:

Correct version affected.

TEST 6:

Version outside affected range.

TEST 7:

Unknown version → NEEDS_VERIFICATION.

TEST 8:

Malformed version → NEEDS_VERIFICATION.

TEST 9:

KEV true increases priority.

TEST 10:

Higher EPSS affects ranking.

TEST 11:

Higher CVSS affects ranking.

TEST 12:

Internet-facing context increases priority.

TEST 13:

Critical service increases priority.

TEST 14:

Different organisation → different ranking.

TEST 15:

CVSS 9+ irrelevant product → excluded/low.

TEST 16:

Duplicate CVE/product → one result.

TEST 17:

Missing EPSS handled safely.

TEST 18:

Missing CVSS handled safely.

TEST 19:

Missing KEV handled safely.

TEST 20:

Unseen Profile D loads without code changes.

TEST 21:

Gold set evaluation runs successfully.

============================================================

34. EDGE CASES

============================================================

Handle:

- missing product

- missing vendor

- missing version

- missing CVSS

- missing EPSS

- missing KEV

- duplicate CVEs

- duplicate CVE/product

- unknown version syntax

- empty profile

- profile with multiple technologies

- vulnerability affecting multiple versions

- malformed CSV rows

- invalid JSON

- unknown organisation

- no matching vulnerabilities

- fewer than 5 valid candidates

- more than 5 candidates

If fewer than five valid candidates exist:

Do NOT fabricate results.

Display:

"Only N high-confidence matches were found."

Then optionally show:

"Additional items requiring verification."

============================================================

35. MULTIPLE TECHNOLOGIES

============================================================

An organisation may have multiple technologies.

For each technology:

1. Match vulnerabilities independently.

2. Associate the matched vulnerability with that technology.

3. Score the vulnerability.

4. Deduplicate CVE/product.

5. Rank globally for the organisation.

If a vulnerability matches multiple assets, preserve the strongest

supported context without double-counting the same CVE excessively.

============================================================

36. RANK STABILITY

============================================================

Use deterministic sorting.

If two vulnerabilities have the same score:

Tie-break using defensible evidence, for example:

1. KEV true first

2. higher EPSS

3. higher CVSS

4. higher match confidence

5. stable CVE lexical order

Do not use random ordering.

============================================================

37. PERFORMANCE

============================================================

The dataset is small.

Prioritize correctness and explainability over premature optimization.

Still:

- load data once

- normalize once

- cache parsed profiles

- avoid unnecessary repeated computation

- keep ranking deterministic

============================================================

38. CODE ARCHITECTURE

============================================================

Use clear modules.

Recommended:

/app

    /data

        loader

        validators

        normalizers

    /matching

        vendor_matcher

        product_matcher

        version_matcher

        confidence

    /ranking

        feature_builder

        scoring

        context

        ranking

    /explanations

        templates

        impact

        next_actions

    /evaluation

        gold_set

        metrics

    /api

        routes

    /ui

        components

    /tests

Keep business logic independent from UI.

The core engine should be callable like:

triage(profile, vulnerabilities)

and return structured results.

============================================================

39. CORE FUNCTION CONTRACT

============================================================

Design the main engine approximately as:

triage(profile, vulnerability_dataset)

returns:

{

    "organisation": {...},

    "summary": {

        "total_vulnerabilities": ...,

        "matched": ...,

        "needs_verification": ...,

        "excluded": ...,

        "top5_count": ...

    },

    "top5": [

        {

            "rank": 1,

            "cve_id": "...",

            "priority": "...",

            "score": ...,

            "confidence": "...",

            "matched_context": {...},

            "evidence": {...},

            "score_breakdown": {...},

            "why": [...],

            "impact": "...",

            "next_action": "...",

            "sources": [...]

        }

    ]

}

The exact implementation is yours, but preserve this conceptual structure.

============================================================

40. CONFIGURATION

============================================================

Do not scatter magic numbers throughout the code.

Create a configuration layer:

SCORING_CONFIG

MATCHING_CONFIG

EXPOSURE_CONFIG

IMPORTANCE_CONFIG

CONFIDENCE_CONFIG

THRESHOLDS

This allows controlled experimentation.

============================================================

41. VALIDATION DASHBOARD

============================================================

Create a small validation view that can show:

Organisation

Gold ranking

System ranking

Top-5 overlap

Top-1 agreement

Ranking metrics

Also show:

"Negative test passed"

and:

"Profile D generalization test passed"

when applicable.

============================================================

42. DEMO FLOW

============================================================

The final demo should be:

STEP 1:

Open application.

STEP 2:

Select Organisation A.

STEP 3:

Show Top 5.

STEP 4:

Open #1.

Show:

WHY #1

score breakdown

context

confidence

next action

source

STEP 5:

Select Organisation B.

Show that Top 5 changes.

STEP 6:

Select Organisation C.

Show that Top 5 changes again.

STEP 7:

Load unseen Profile D.

Show the same engine works.

STEP 8:

Show high-CVSS irrelevant vulnerability.

Explain:

"CVSS is high, but this organisation does not use the affected

technology, so it is excluded/not prioritised."

STEP 9:

Show a NEEDS_VERIFICATION case.

STEP 10:

Show gold-set validation.

============================================================

43. GOLD SET ANTI-OVERFITTING RULE

============================================================

Never hard-code gold-set results.

Never create special cases for individual CVEs.

Never tune dozens of arbitrary parameters to memorize five examples.

The gold set is a validation signal, not the production answer.

Prefer simple, defensible, generalizable logic.

============================================================

44. QUALITY PRIORITIES

============================================================

Prioritize work in this exact order:

1. Correct data loading

2. Correct vendor/product matching

3. Correct version handling

4. Correct relevance filtering

5. Correct personalised ranking

6. Explainability

7. Confidence

8. Negative test

9. Profile D generalization

10. Gold-set validation

11. UI polish

12. Optional AI enhancement

Do NOT reverse this order.

A beautiful UI with incorrect matching is a bad solution.

============================================================

45. SELF-CRITIQUE LOOP

============================================================

After implementation, act as a strict competition judge.

Ask:

A. Is the result actually personalised?

B. Can I understand why #1 is #1?

C. Does CVSS alone dominate?

D. Can a high-CVSS irrelevant CVE be excluded?

E. Are versions handled safely?

F. Are uncertain cases visible?

G. Are sources traceable?

H. Are explanations grounded?

I. Does Profile D work without code changes?

J. Does the system work offline?

K. Does the gold set provide reasonable validation?

L. Is the system deterministic?

M. Can a non-security expert understand it?

N. Are recommendations defensive?

O. Is anything fabricated?

Fix every weakness you find.

============================================================

46. IMPORTANT SECURITY CONSTRAINT

============================================================

This is a defensive cybersecurity application.

Do not:

- scan real systems

- probe real infrastructure

- execute exploit code

- generate malware

- generate payloads

- perform exploitation

- collect personal data

Only process the supplied/fictional/public vulnerability information.

============================================================

47. FINAL ACCEPTANCE CRITERIA

============================================================

The project is NOT finished until:

[ ] All supplied files load correctly.

[ ] Actual schemas are validated.

[ ] Multiple profiles work.

[ ] Unseen Profile D works.

[ ] Vendor matching works.

[ ] Product matching works.

[ ] Version matching works.

[ ] Unknown version becomes NEEDS_VERIFICATION.

[ ] Irrelevant products are excluded.

[ ] CVSS is not the only ranking signal.

[ ] At least three visible signals are used.

[ ] KEV is represented.

[ ] EPSS is represented.

[ ] CVSS is represented.

[ ] Exposure is represented where profile data supports it.

[ ] Importance is represented where profile data supports it.

[ ] Match confidence is represented.

[ ] Duplicate CVE/product records are handled.

[ ] Top 5 is shown by default.

[ ] Every Top 5 item has a reason.

[ ] Every Top 5 item has confidence.

[ ] Every Top 5 item has source information.

[ ] Every Top 5 item has a safe next action.

[ ] No facts are fabricated.

[ ] High-CVSS irrelevant negative test passes.

[ ] Gold-set validation exists.

[ ] No gold-set hard-coding exists.

[ ] System is deterministic.

[ ] System works without live APIs.

[ ] System works without paid APIs.

[ ] UI is understandable without developer narration.

[ ] Automated tests pass.

[ ] README explains architecture and scoring.

[ ] README explains limitations.

[ ] Demo workflow is documented.

============================================================

48. FINAL DELIVERABLES

============================================================

Produce:

1. Complete working application.

2. Clean source code.

3. Automated tests.

4. README.

5. Architecture documentation.

6. Scoring methodology.

7. Matching methodology.

8. Gold-set validation report.

9. Demo instructions.

10. Example outputs for the supplied profiles.

11. Negative-test demonstration.

12. Profile-D/generalization demonstration.

At the end, provide a concise engineering report:

- What was implemented

- Architecture

- Matching algorithm

- Version algorithm

- Ranking formula

- Personalisation mechanism

- Gold-set results

- Test results

- Known limitations

- How to run the application

MOST IMPORTANT:

Build a GENERAL decision engine.

Do not build a hard-coded answer generator.

The winning system should be able to receive:

ANY VALID ORGANISATION PROFILE

+

THE SUPPLIED VULNERABILITY DATA

and produce:

TOP 5

+

WHY

+

IMPACT

+

NEXT ACTION

+

CONFIDENCE

+

SOURCE

in a deterministic, explainable, defensible way.

Start by inspecting the actual files.

Do not start by inventing an architecture based only on assumptions.

## Development

```sh
git clone <this-repository-url>
cd <repository-name>
bun install
bun run dev
```
