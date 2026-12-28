# CVE.org training data provenance

## Source and rights

The curated dataset in `datasets/cveorg-cwe-20261228.jsonl` was prepared from
the official CVE List using the CVE Search API. CVE.org identifies the
`cvelistV5` repository as the current official CVE record download source.

- Official source: <https://www.cve.org/Downloads>
- Search API: <https://search.cve.org/api-docs/>
- Responsible-use guidance: <https://cveproject.github.io/search-api-responsible-use>
- Terms of Use: <https://www.cve.org/Legal/TermsOfUse>
- Copyright designation: CVE® List copyright © The MITRE Corporation. CVE is a
  trademark of The MITRE Corporation.

The copied CVE material is subject to the CVE Program Terms of Use. Check the
linked terms before redistributing this dataset or model. This project is not
endorsed or certified by the CVE Program or MITRE.

## Collection and preparation

Collected on 2026-12-28 from five targeted, `CNA_ONLY` API queries for
`CWE-79`, `CWE-89`, `CWE-434`, `CWE-94`, and `CWE-77`. Each query requested up
to the 500 most recently published records and excluded rejected records. The
prepared dataset retains English CNA descriptions with exactly one selected
CWE label, deduplicated by CVE ID. The exact request metadata and response
SHA-256 digests are recorded in
`training_runs/cveorg-cwe-20261228.json`.

The final dataset has 2,225 records: 1,557 train, 334 validation, and 334 test.
The prepared JSONL and model artifact are included so the reported run can be
reproduced locally. The artifact digest is in the training report.

## Intended interpretation

This is an experimental classifier of CVE descriptions into five CWE labels.
It is not a model of scanner observations, does not validate findings, and is
not enabled in the application. Test accuracy was 82.3%; after excluding exact
normalized description matches that crossed splits, accuracy was 80.8% on 307
records. Near-duplicate and temporal/source leakage have not been assessed.
The Naive Bayes posterior is uncalibrated.
