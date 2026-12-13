# Spec

Goal: score bias, data leakage and prompt injection risk for a synthetic AI system from runnable evidence, classify its EU AI Act tier, write a risk register mapped to NIST AI RMF, EU AI Act, ISO/IEC 42001 and OWASP LLM ids, and refuse when evidence is missing, stale, contradicted or tampered.

Inputs: the case folders under `cases/` (evidence files and `expected.json` each), `frameworks.json`, `crosswalk.tsv`. All data is synthetic.

Outputs: one table row per case (engine result, expected result, match) and `cases: N/N match`; the pytest summary; `mutants: K/K killed`.

Invariants: every case matches its expected result, a refusal names its reason code, and each mutant of `assess.py` turns the evaluator or the tests red.

Limits: engineering evidence, not legal advice; no certification is claimed; the framework mappings are the author's reading. See the README Limitations section.

| step | command | what it proves |
|---|---|---|
| oracle | `python3 evaluate.py` | every case folder gives its expected PASS or REFUSE result |
| test suite | `make test` | the evaluator and the pytest suite pass on the working tree and in a fresh clone |
| mutation pass | `make mutants` | each planted fault in `assess.py` is caught, exit 0 only when all are killed |
| results block | `make check` | the README output block equals what `report.py` prints from the code |
