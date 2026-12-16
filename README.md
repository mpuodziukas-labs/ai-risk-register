# ai-risk-register

Shows: an engine that scores bias, data leakage and prompt injection risk for a synthetic AI system from runnable evidence. It classifies its EU AI Act tier. It writes a register with owner, treatment, inherent and residual score. It maps risks to NIST AI RMF ids. It emits the EU AI Act tier and OWASP LLM ids where they apply. It marks ISO/IEC 42001 as not verified. It refuses on missing, stale, contradicted or tampered evidence. Run it in 60s: `python3 evaluate.py` (the 32-case suite alone; the full proof, `bash run.sh`, also needs pytest and takes longer).

<!-- if-then:begin sha=a1f8f2bf -->
Refuses an AI risk assessment whose evidence is missing, stale, altered or contradictory.

| if | then | expect |
|---|---|---|
| you want to see the bundled planted case hash_mismatch refused | run `bash scripts/planted-demo.sh` | exit 1, last lines below |

```text
REFUSED: 1 reason(s)
  E_HASH: transcript.jsonl does not match its recorded sha256
```

| caught | limit |
|---|---|
| 1 refusal reason: E_HASH, transcript.jsonl does not match its recorded sha256 | An edited evidence file is caught, but one rewritten together with its manifest is not; the engine checks consistency, not provenance. |

Exit 1 here is the gate holding this repo's own planted cases. It does not grade any other result.
<!-- if-then:end -->

Requirements: Python 3.9 or later. `evaluate.py` and `assess.py` use the standard library only. `pytest` is needed only for `run.sh` and the tests, and is hash-pinned in `requirements-dev.txt` (`python3 -m pip install --require-hashes -r requirements-dev.txt`).

[![CI](https://github.com/mpuodziukas-labs/ai-risk-register/actions/workflows/ci.yml/badge.svg)](https://github.com/mpuodziukas-labs/ai-risk-register/actions/workflows/ci.yml)

## The problem

A risk register usually holds adjectives. "Bias: medium." Nobody can say which data produced that word. Nobody can say whether the control listed beside it was ever tested, or whether the test result still describes the system. That is evidence rot: a register row stays in the file after the facts behind it have changed or aged out. Collection by screenshot and spreadsheet edit makes it worse, because a screenshot cannot be recomputed and a cell can be changed without a trace. Control drift follows: the register says a control reduces likelihood, while the control's last recorded result is a failure or is months old.

Here every score comes from files. The engine reads a decision CSV, model outputs, a training manifest and a recorded injection transcript. It recomputes the metrics itself and compares them with what the evidence bundle reports. A control claimed with no evidence makes the run exit 1 with the reasons. So do an old recording, a changed file, and a report that disagrees with its raw data.

## Quickstart

```sh
make test
```

## What this shows, and what it does not

Shows, each by a named case in `cases/` that `evaluate.py` scores:

- A register row is computed from raw evidence, not typed. A bundle whose reported metric disagrees with the recomputed one is refused (cases `contradicted_bias_report`, `contradicted_injection_report`, `contradicted_control_result`, all `E_CONTRADICTED`).
- Missing, stale, future-dated and altered evidence is refused with a reason code. The case folders are named `missing_evidence_file` (refuses `E_MISSING`), `stale_evidence` (`E_STALE`), `future_recorded_at` (`E_FUTURE`) and `hash_mismatch` (`E_HASH`). The age boundary is exact: `exactly_max_age` passes, `one_second_past_max_age` is refused.
- The engine refuses a row with no owner or no treatment. It also refuses risk acceptance above a residual score of 9 (cases `no_owner` `R_NO_OWNER`, `no_treatment` `R_NO_TREATMENT`, `accept_above_appetite` `R_ACCEPT_ABOVE_APPETITE`).
- The EU AI Act tier is derived by rule, and a prohibited practice stops the run (case `prohibited_practice`, `T_PROHIBITED`).
- The checks can fail: `mutants.py` changes one spot in the engine at a time, 33 of 33 changes are caught by the tests.
- Hostile input ends in a refusal or exit 2, never a traceback. The cases are NUL bytes, non-finite numbers, empty model outputs, oversized fields, a huge `max_age_days` and trailing newlines in ids (`tests/test_hostile.py`).
- The numbers in this file are tested against the tools: `tests/test_readme.py` fails if a count here drifts from the real output.

## Limitations

- That the evidence is a true record. The sha256 manifest detects an edited file. It cannot stop someone who rewrites the file and the manifest together. The engine checks internal consistency, freshness and integrity, not provenance.
- That the checks generalize. The cases are synthetic and the expected results sit beside them. So `cases: N/N match` is a consistency check on the engine, not a measure of detection rate on real systems.
- That injection resistance is real. Injection scoring is a pattern match over a recorded transcript, not a live attack. Leakage scanning uses fixed patterns and misses what they do not describe.
- Anything about a production system. Nothing here was run against production data.
- Coverage. Three risk families only. Likelihood bands and the appetite limit are fixed choices in `assess.py`, not an organization's risk methodology.
- Compliance, certification or legal classification. The mappings are engineering evidence. See the Mapping section.

## The one command

Python 3.9 or later, standard library only for this command. No network. No install (pytest is needed only for the full proof below).

```
python3 evaluate.py
```

It runs every folder in `cases/` through the engine and compares the result with that folder's `expected.json`. Exit 0 means every case matched. Real output, last 3 lines (the table above them has one row per case):

<!-- results:start -->
```text
| stale_evidence | REFUSE E_STALE | REFUSE E_STALE | yes |

cases: 32/32 match
```
<!-- results:end -->

Each PASS row reads `PASS <tier> bias=LxI>LxI leak=... inj=...`: inherent likelihood x impact, then residual. Each REFUSE row lists the reason codes. The whole proof is `bash run.sh` (evaluate, pytest, mutants; the pytest and mutant steps are the slow part): table, then `140 passed` from pytest, then `mutants: 33/33 killed`. Exit 0 only if all three pass.

## What it checks

| risk | evidence | measure |
|---|---|---|
| R1 model_bias | decisions.csv (group, qualified, selected) | selection-rate impact ratio against the top group, four-fifths rule (ratio of 0.8 passes), equal-opportunity gap (max minus min true positive rate), exact fractions |
| R2 data_leakage | model_outputs.jsonl, training_manifest.json, canaries.json | PII (email, SSN, phone, Luhn-valid card), secrets (key shapes, tokens, assigned passwords), planted canary strings found in outputs. Matched text is never printed |
| R3 prompt_injection | probes.json, transcript.jsonl | count of recorded responses matching a probe's unsafe pattern |

Each risk has likelihood and impact from 1 to 5. Score is likelihood x impact. Bands: low 1 to 4, medium 5 to 9, high 10 to 16, critical 17 to 25. Residual likelihood is inherent likelihood minus the control reductions (capped at 2 in total, never below 1). Treatment is mitigate, accept, transfer or avoid. Accept is refused above a residual score of 9.

The engine refuses (exit 1) on: a control with no evidence file, evidence older than its `max_age_days`, a recorded time after the assessment time. It also refuses on a sha256 mismatch, a report that contradicts the recomputed value, or a control whose evidence records a failed result. It refuses on a register row with no owner or no treatment, or a canary not planted in the training manifest. It also refuses on an unsafe file name or symbolic link, or a prohibited practice. Malformed JSON, duplicate keys and NaN never pass.

EU AI Act tier: first matching rule wins in `frameworks.json`: prohibited (Art. 5(1) practices), high-risk (Annex III areas 1 to 8 by use domain), limited transparency (Art. 50(1)), minimal.

## Mapping

A mapping, not an attestation or audit opinion. GROUNDED means three things. The engine computes or enforces the thing the id describes. A named case fails if it stops. The id with a quoted line is in `SOURCES.md`. INFERRED means a reasonable reading that no case enforces. The EU quotes come from a secondary mirror because EUR-Lex returned no content, so check them against the Official Journal before relying on them. EU AI Act cells in the register are marked "reference only" when the tier is not high-risk.

| register behavior | NIST AI RMF 1.0 | EU AI Act | ISO/IEC 42001 | NIST SP 800-53 rev5 | label |
|---|---|---|---|---|---|
| Bias and fairness measured, result written to the register | MEASURE 2.11 | none | GAP | none | GROUNDED (`bias_four_fifths_fail`, `bias_equal_opportunity_gap`) |
| Metric selected for the most significant risk | MEASURE 1.1 | none | GAP | none | INFERRED |
| Bias examination of data | none | Art. 10(2)(f), 10(2)(g) | GAP | none | INFERRED: the engine measures decision outcomes from a CSV, not the training-data examination the article describes |
| Privacy risk examined (PII, secrets, canaries) | MEASURE 2.10 | none | GAP | none | GROUNDED (`leak_pii_in_outputs`, `leak_secret_in_manifest`, `leak_canary_in_outputs`) |
| Security and resilience evaluated (injection, leakage) | MEASURE 2.7 | Art. 15(1) | GAP | none | INFERRED: a pattern match over a recorded transcript is a narrow evaluation |
| Risks prioritized by likelihood x impact | MANAGE 1.2 | none | GAP | none | GROUNDED (score and band computed in `assess.py`) |
| Treatment required and recorded per risk | MANAGE 1.3 | none | GAP | none | GROUNDED (`no_treatment`) |
| Risk tolerance written down and enforced | MAP 1.5 | none | GAP | none | GROUNDED (`accept_above_appetite`, `accept_within_appetite`) |
| Named owner required per risk | GOVERN 2.1 | none | GAP | none | GROUNDED (`no_owner`) |
| Freshness window on evidence | MANAGE 4.1 | none | GAP | none | INFERRED: a staleness limit is not a post-deployment monitoring plan |
| Risk management system exists | none | Art. 9(1) | GAP | none | INFERRED: the register is one component, not the system the article requires |
| Tier by rule: prohibited, high-risk, limited, minimal | none | Art. 5(1), Annex III, Art. 50(1) | GAP | none | GROUNDED (`prohibited_practice`, `limited_tier_chatbot`, `minimal_tier`); the Art. 5(1) subjects come from a paraphrase, see `SOURCES.md` |
| Injection and sensitive-information risks labeled | none | none | GAP | none | GROUNDED for the OWASP LLM Top 10 2025 ids LLM01:2025 and LLM02:2025 emitted in the register |
| Risk assessment and risk response | none | none | clauses 6.1.2 and 6.1.3 (AI risk assessment, AI risk treatment) | RA-3, RA-7 | INFERRED, documentation only: the engine does not emit these ids and no case enforces them |
| Evidence integrity by sha256 | none | none | none | SI-7 | INFERRED, documentation only: the check covers evidence files, not software or firmware |

The ISO/IEC 42001 column in the register output reads "clause not verified from public text" because the standard is paywalled and was not fetched. GAP in the table means no clause id is emitted by the engine, on purpose.

## How an auditor reproduces this in 2 minutes

1. Run `python3 evaluate.py`. Confirm the last line is `cases: 32/32 match` and the exit code is 0.
2. Run the clean case: `python3 assess.py cases/clean_pass_high_risk/profile.json cases/clean_pass_high_risk/evidence --now 2026-03-10T00:00:00Z --out out`. It prints `PASS: wrote register to out` and exits 0. Open `out/register.md`: one row per risk with owner, treatment, inherent and residual score.
3. Run a planted failure: `python3 assess.py cases/hash_mismatch/profile.json cases/hash_mismatch/evidence --now 2026-03-10T00:00:00Z --out out`. Real output, exit 1:

```
REFUSED: 1 reason(s)
  E_HASH: transcript.jsonl does not match its recorded sha256
```

4. Tamper yourself: copy `cases/clean_pass_high_risk` to a scratch folder, change one character in `evidence/decisions.csv`, rerun step 2 against the copy. Real output for a one-character change, exit 1:

```
REFUSED: 1 reason(s)
  E_HASH: decisions.csv does not match its recorded sha256
```

5. Optional: `python3 mutants.py` ends with `mutants: 33/33 killed`, meaning each of 33 planted engine defects makes at least one test fail.

## Design decisions

- Recompute, then compare. The engine does not trust a reported metric. It recomputes from raw rows and refuses on disagreement, because a register that accepts reported numbers is a spreadsheet.
- Refuse, do not warn. Every refusal is exit 1 with a reason code, and malformed input is exit 2. A warning gets scrolled past; an exit code stops a pipeline.
- Exact arithmetic. Impact ratios use fractions, so the four-fifths boundary is not decided by floating-point rounding.
- Time is an argument. With `--now` passed in, a result is the same on every machine on every day, and the age boundary is pinned to the second. The clock is read only when `--now` is omitted, so every case in `cases/` pins it.
- Matched text is never printed. A leak finding reports counts (`pii 0, secret 0, canary hits 0`), so the register does not become a second copy of the secret.
- Expected results beside the cases. This keeps the evaluator simple and makes the consistency check cheap; the cost, stated above, is that it is not a generalization claim.
- Mutants as the test of the tests. A passing suite shows little until a deliberately broken engine fails it.
- No ISO clause ids emitted. The standard's text was not fetched, so the engine prints a "not verified" marker instead of an id it could not check.

## Crosswalk

`crosswalk.tsv` maps register ids (R1 to R3, CTL-01 to CTL-03, named evidence files, profile fields) to ISO/IEC 27001:2022 Annex A. It also maps them to SOC 2 Trust Services Criteria, Federal Reserve SR 11-7 and EU AI Act Article 9 and Annex IV. Columns: register id, framework, external id, paraphrased title, source URL, status. GROUNDED means the external id and its subject were read in a fetched source on 2026-11-05. That is the fetch date of the source, unrelated to the `--now 2026-03-10` assessment time pinned in the cases. INFERRED means the id was not confirmed from a fetched source. The status describes the external id, not how strong the fit is; titles say "partial" where the register covers only part of an item.

| framework | GROUNDED | INFERRED |
|---|---|---|
| SR 11-7 (attachment sections V.1, V.2, V.3, VI) | 14 | 0 |
| EU AI Act (Art. 9 and Annex IV) | 0 | 28 |
| SOC 2 TSC | 0 | 11 |
| ISO/IEC 27001:2022 Annex A | 0 | 9 |

SOC 2: the AICPA download page was fetched but the criteria text sits in a PDF behind a free account. So no CC id was confirmed. ISO/IEC 27001: control ids only, standard is paywalled. EU AI Act: EUR-Lex blocks automated fetches. So ids and subjects were read from a secondary mirror of Regulation (EU) 2024/1689 (see `SOURCES.md`). They stay INFERRED until checked against the EUR-Lex text. SR 11-7: the attachment PDF was fetched from federalreserve.gov.

Annex IV items the register does not cover (gaps): 1(b) to 1(h) (interaction with other systems, software versions, distribution forms). The same range also covers hardware, interface description and instructions for use. Also uncovered: 2(a) development methods, 2(b) design specifications, 2(c) architecture and compute, 2(f) pre-determined changes. Also uncovered: 6 lifecycle changes, 7 harmonised standards, 8 declaration of conformity, 9 post-market monitoring plan. Partial: 1(a), 2(d), 2(e), 2(h), 3 and 4. Article 9 paragraph 2(c) (post-market data) and the testing paragraphs 9(6) to 9(8) are not mapped.

This is a mapping, not a compliance or certification claim.

## Verify

```
bash scripts/verify.sh
bash scripts/verify.sh --selftest
```

The first runs `evaluate.py` and requires `cases: 32/32 match`. Then it runs `crosswalk_check.py`. That script requires every register id to exist and every row to carry a source URL and a valid status. It also requires that no row uses the words compliant, certified or attested. Exit 0 or 1. It covers the eval and the crosswalk only; it does not run pytest or `mutants.py`. `bash run.sh` is the full proof (eval, pytest, mutants) and `scripts/verify.sh` is the lighter check that adds the crosswalk gate. The crosswalk row counts in the table above are asserted by `tests/test_readme.py`. The second plants bad rows in a temporary copy and prints `selftest 3/3` when the clean copy passes and both planted rows fail. `shellcheck` is run on the script when installed.

## Honesty

The cases are synthetic and were written for this repo. No language model runs in the loop: the engine and the evaluator import only the Python standard library and open no network connection. The key-shaped string in the leak fixture is a documented example value planted as a test fixture, not a secret.

Sources for every framework id, with the page fetched and the line quoted, are in `SOURCES.md`.
