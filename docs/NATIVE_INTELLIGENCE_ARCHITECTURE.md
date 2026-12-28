# Native Intelligence Architecture

## Phase 2 boundary

`backend/native_intelligence/` defines provider-independent contracts for local
data preparation, training, inference, runtime readiness, confidence, and
provenance. It contains no active model implementation and registers no default
predictor. A runtime must not be reported as ready until a concrete local
implementation and its required artifacts are available.

## Responsibilities and authority

- Native inference may classify, prioritize, or draft guidance from supplied
  data. Its results are predictions, not scan observations.
- Evidence references point to existing scanner or analyst records. The runtime
  contract cannot create evidence or confirm a vulnerability.
- VAPT authorization, tool execution, evidence collection, deterministic
  validation, and finding lifecycle remain in their existing services.
- Existing explainable cyber risk and quantitative risk engines remain
  authoritative for their current calculations. A prediction cannot overwrite
  their outputs without a separately reviewed integration change.
- Runtime unavailability must be explicit. No placeholder or mock prediction is
  a successful inference result.

## Contract flow

1. A preparation implementation receives explicitly selected source records
   and emits a dataset manifest with source accounting, label schema, split
counts and fractions, split strategy and seed, version, and content digest.
2. A training implementation consumes that manifest and emits a training report
   only after it has trained and evaluated an artifact. The report binds the
   dataset version, evaluation split, metrics, artifact path, and digest.
3. An inference implementation describes readiness and supported tasks, then
   accepts a typed request with source evidence references and per-request time
   and optional memory ceilings.
4. A prediction records task, status, structured output, confidence metadata,
   runtime/model versions, artifact digest, and evidence references.
   Implementations must validate each prediction against its request before
   handing it to an agent; cited evidence must have been supplied by the caller.

## Confidence

Confidence is optional. If present, its method must be named. A score is not
considered calibrated unless the result includes the evaluation dataset version
and a positive calibration sample count. Model self-assessment alone does not
meet this contract. Calibrated confidence still does not replace deterministic
validation or supporting evidence.

## Phase 3 local classifier

The first concrete task is finding-text classification using a local
Multinomial Naive Bayes implementation in the Python standard library. Dataset
preparation accepts only caller-supplied records with explicit labels; it does
not derive labels from scanner output. It writes deterministic train,
validation, and test splits and refuses to overwrite an existing dataset file.

Training verifies the dataset digest and evaluates against the held-out test
split. The artifact is JSON, written with create-only semantics, and its SHA-256
is included in the training report. Inference verifies that digest before
loading the artifact. The model reports an uncalibrated posterior score;
training evaluation records accuracy, macro precision/recall/F1, Brier score,
and expected calibration error. These evaluation metrics do not make the
posterior calibrated. The runtime enforces request timeouts. It fails closed if
a caller requests a hard per-request memory ceiling because this in-process
implementation cannot guarantee one; deployment isolation is still needed for
hard memory limits.

There is no production dataset or trained artifact in this phase. An
experimental CVE.org CWE-classification run is included under
`backend/native_intelligence/`. It contains 2,225 curated CVE descriptions,
the trained local artifact, source attribution, and a training report. The
model reached 82.3% accuracy and 82.3% macro F1 on its 334-record random test
split. Excluding 27 test rows with exact normalized text shared across splits,
accuracy was 80.8% on 307 records. Near-duplicate and temporal leakage remain
unassessed. These CVE descriptions do not represent Argolock scanner findings,
so this model is not configured for application inference or treated as
operationally validated. See `backend/native_intelligence/CVE_DATA_PROVENANCE.md`
for source and reuse terms.

## Phase 4 integration boundary

Application workers no longer select hosted or external model clients. The
OpenAI, Anthropic, and Ollama client modules and SDK dependencies were removed.
The compatibility factory returns a fail-closed adapter that immediately raises
into existing deterministic fallback paths. This keeps scanner parsing,
rule-based risk scoring, report generation, Shannon analysis, and evidence-gated
safe probes available without network model inference.

The packaged CVE.org classifier is configured by default using its recorded
artifact digest and version. During AI analysis, the worker passes raw scanner
observations to it in shadow mode and stores idempotent predictions in
`native_intelligence_shadow`, linked to the Mongo source record and scanner
tool. Existing tool-provided CWE labels are compared only when the tool supplied
one of the model's classes; the former OWASP heuristic is not treated as a CWE
baseline. `GET /api/scans/{scan_id}/native-intelligence` returns those records
with tenant checks and bounded pagination.

The classifier was trained on CVE descriptions, not Argolock scanner output.
Its scanner-facing output is therefore diagnostic shadow data and is not
operationally validated. Predictions do not change findings, severity,
remediation, validation, or CRQ results, and are explicitly returned with
`predictions_are_findings: false`. Missing or invalid artifacts skip shadow
inference and leave the existing deterministic and fail-closed paths in place.

The exploit-agent fallback now confirms only a candidate whose category matches
specific live safe-probe evidence. Reflection by itself does not confirm XSS.
Exploit-stage authorization and scope gates remain in front of those probes.

The frontend sequential-pipeline client no longer synthesizes stages, findings,
approvals, or artifacts when the backend is unavailable. It returns the backend
error so operators cannot mistake local demo data for scan results.

The runtime status endpoint and UI now report artifact readiness, and deployment
documentation no longer requests provider keys. Regression coverage verifies
local shadow inference, fail-closed behavior, evidence-backed exploit fallback,
VAPT/CRQ continuity, and backend-unavailable frontend behavior. No task is
considered operationally trained until an appropriate, traceable dataset and
verifiable evaluation evidence exist.

## Native tool-set planning agents

`backend/agents/toolset_agents.py` defines separate deterministic planners for
passive discovery, network mapping, web mapping, curated vulnerability scanning,
and controlled exploitation. Each plan contains its tool set and its own
bounded rules. Plans are recorded in the scan document as `agent_plan` for
review. They do not launch tools, change findings, or replace the existing
scope, authorization, rate, and approval checks used by workers.

The controlled exploitation planner stays disabled unless the scan explicitly
opts in, and still marks every stage as requiring the existing approval gate.
Passive discovery outputs remain candidates and do not automatically extend
scope. The plan is rule-based because the packaged model only classifies CVE
descriptions; it is not a generative agent model and does not decide tool
actions.

`POST /api/scans/scope-draft` returns a narrow scope draft with safe defaults.
It leaves `authorized` false, preserves only the supplied host, and asks the
operator to confirm ownership and exclusions. Drafting a scope never creates
or starts a scan.
