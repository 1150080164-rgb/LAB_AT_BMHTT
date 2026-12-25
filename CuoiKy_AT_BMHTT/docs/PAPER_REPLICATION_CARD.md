# Paper replication card

## Source and scope

- **Paper:** Chon Abraham, France Bélanger, and Sally Daultrey, “Promoting
  research on cyber threat intelligence sharing in ecosystems,” *Journal of
  Cybersecurity*, 2025, article tyaf016.
- **DOI:** <https://doi.org/10.1093/cybsec/tyaf016>
- **Source used:** [`BaiBao/BaoGoc.pdf`](../BaiBao/BaoGoc.pdf), especially the
  abstract, the CTI-sharing framework sections, Figure 2, Table 2, and the
  conclusion.
- **Replication scope:** conceptual mapping only. The paper is a perspective
  that proposes a CTI-sharing research framework; it does not specify a
  retrieval algorithm, CAPEC dataset, SAST benchmark, or accuracy result that
  DT080 could reproduce numerically.

## Method and evidence in the paper

The authors develop a perspective and research agenda from a transdisciplinary
review of theory and mixed-methods work conducted over five years. The paper
reports insights from **40 cybersecurity professionals** across national
cybersecurity authorities, large organizations and sector ISACs, CTI platform
providers, public-sector and defense entities, academia, and law enforcement.
Table 2 reports 5 senior investigating officials, 20 CISOs/directors, 6
CISO/vice-presidents from CTI platform providers, and 9 senior cyber
intelligence officers.

The paper describes structured and semi-structured interviews, lasting about
30–60 minutes, and SME panel discussions at cybersecurity conferences and
symposia over two years. The authors report thematic analysis and use exemplary
quotes for codes where the insight represented majority sentiment. The
resulting framework organizes ten factors into four influences, three
willingness-to-share enablers, and three capability-maturity enablers. The
article states that underlying data are available from the corresponding author
on reasonable request.

## Framework-to-DT080 mapping

| Factor in the paper | DT080 component | Evidence in this repository | Limit |
|---|---|---|---|
| **Influence — Trust in people** | Analyst review, approval/correction, and decision audit | [`src/dashboard.py`](../src/dashboard.py), [`src/analyst.py`](../src/analyst.py), [`src/database.py`](../src/database.py) | A local analyst workflow does not measure interpersonal trust or trust networks. |
| **Influence — Trust in technology** | Input provenance, normalized findings, CAPEC retrieval, and persisted outputs | [`src/real_datasets.py`](../src/real_datasets.py), [`src/ingest.py`](../src/ingest.py), [`src/mapping.py`](../src/mapping.py), [`data/manifest.json`](../data/manifest.json) | Integrity/provenance controls are not an empirical trust-in-technology construct. |
| **Influence — Zero Trust for CTI sharing** | Input validation and parameterized SQLite operations provide a limited security analogue | [`src/ingest.py`](../src/ingest.py), [`src/analyst.py`](../src/analyst.py), [`src/database.py`](../src/database.py) | DT080 is not a Zero Trust architecture: it has no continuous identity, device, or transaction-policy enforcement. |
| **Influence — Compliance requirements and challenges** | Dataset source/license provenance and explicit separation of public labels from scanner inference | [`data/manifest.json`](../data/manifest.json), [`src/real_datasets.py`](../src/real_datasets.py), [`README.md`](../README.md) | This is data-governance documentation, not a study of regulatory compliance, liability, or jurisdictional constraints. |
| **Willingness — Actionability** | CAPEC recommendation, remediation text, confidence, and review routing | [`src/mapping.py`](../src/mapping.py), [`src/dashboard.py`](../src/dashboard.py), [`results/real_sast_inference.csv`](../results/real_sast_inference.csv) | No analyst study tests whether the recommendations are usable or change remediation behavior. |
| **Willingness — Reciprocity** | Persisted analyst corrections can improve the local mapping record | [`src/analyst.py`](../src/analyst.py), [`src/database.py`](../src/database.py) | Corrections are local; there is no reciprocal exchange, partner ecosystem, or benefit-sharing experiment. |
| **Willingness — Retribution** | Local persistence and audit history offer a limited accountability mechanism | [`src/database.py`](../src/database.py), [`src/analyst.py`](../src/analyst.py) | The prototype does not model fear of retaliation, attribution risk, disclosure policy, or organizational incentives. |
| **Maturity — Tradecraft** | SAST normalization, CWE/CAPEC mapping, ranking explanations, and error analysis | [`src/ingest.py`](../src/ingest.py), [`src/experiments.py`](../src/experiments.py), [`src/xai.py`](../src/xai.py) | Mapping quality is not a measure of CTI analyst skill, intelligence production, or tradecraft maturity. |
| **Maturity — Platform** | Python pipeline, SQLite persistence, and Streamlit analyst interface | [`src/pipeline.py`](../src/pipeline.py), [`src/database.py`](../src/database.py), [`src/dashboard.py`](../src/dashboard.py) | A single-machine prototype does not test interoperability, scaling, federation, or secure ecosystem exchange. |
| **Maturity — Governance** | Manifest, split protocol, fixed seeds, review status, and audit log | [`data/manifest.json`](../data/manifest.json), [`src/experiments.py`](../src/experiments.py), [`src/analyst.py`](../src/analyst.py) | This is experiment and application traceability, not organizational governance maturity or policy effectiveness. |

## Replication limits and open work

1. **Different research object:** the source is a conceptual CTI-sharing
   perspective, while DT080 is a software prototype for SAST-to-CAPEC mapping.
   There is no source-paper algorithm or mapping-accuracy result to reproduce.
2. **No participant-level replication:** the paper reports 40 professionals,
   but the project has no corresponding interview sample, interview protocol,
   transcripts, or participant-level data. The paper says its underlying data
   are available on reasonable request.
3. **Qualitative coding reproducibility:** the paper describes thematic
   analysis and majority-sentiment quotes; a DT080 replication would need the
   coding scheme, coder procedure, and agreement evidence, which are not
   reproduced in this repository.
4. **No causal/statistical validation of the ten factors:** the framework
   proposes factors and research questions; this project does not test their
   effects on organizational CTI sharing outcomes.
5. **No operationalization equivalence:** a software feature is only an
   analogy to a human, organizational, or ecosystem construct. The mapping
   table therefore records a limit for every factor rather than claiming
   construct-level replication.
6. **No ecosystem-level experiment:** DT080 has no multiple organizations,
   CTI-sharing partners, exchange platform, or reciprocity measurement.
7. **Dataset label scope differs:** MITRE and NVD CAPEC targets are derived
   from catalog CWE-to-CAPEC relations; OWASP CAPEC sets are derived from
   official OWASP CWE labels plus MITRE relations. These are not expert
   assessments of whether a particular CTI item should be shared.
8. **Further validation is needed:** scanner findings, analyst decisions,
   remediation usefulness, and performance on unseen projects should be
   evaluated with independent gold annotations before making operational
   effectiveness claims.

## Reproducibility pointers

Run the pipeline and tests from the project root using the commands in
[`README.md`](../README.md). Generated metrics, seed-level outputs, stress-test
results, provenance, and figures are stored under [`results/`](../results/).
