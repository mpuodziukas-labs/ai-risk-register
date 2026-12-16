# Controls

This is a control template, not an operating control. Each row names a NIST control this repo supports and the command that shows it. "Supports" means the repo is evidence toward the control. It does not mean that any system has put the control in place or that the control works there.

<!-- controls:begin sha=83adaba8 -->
| framework | control | control title | what this repo does | proving command |
|---|---|---|---|---|
| NIST SP 800-53 Rev 5 | RA-3 | Risk Assessment | Recomputes risk metrics from recorded evidence and refuses stale, altered or contradicted evidence. | `python3 evaluate.py` |
| NIST SP 800-53 Rev 5 | SI-7 | Software, Firmware, and Information Integrity | Refuses an evidence file whose sha256 differs from the recorded value. | `python3 evaluate.py` |
| NIST AI RMF 1.0 | MANAGE 1.3 | AI risks prioritized, responded to and managed | Refuses a register row that has no owner or no treatment. | `python3 evaluate.py` |
| NIST SP 800-53 Rev 5 | SA-11 | Developer Testing and Evaluation | Plants faults in the assessment engine and requires the tests to fail. | `make mutants` |
<!-- controls:end -->

The OSCAL file [controls/assessment-results.json](controls/assessment-results.json) also holds the 4 SP 800-53 and AI RMF rows. The receipts-to-oscal tool wrote it in OSCAL 1.1.x from one run of each command. It leaves out the CSF 2.0, SSDF and AI 600-1 rows, because the tool reads only SP 800-53 and AI RMF ids. A script writes this page. To change it, edit the row source and rebuild.
