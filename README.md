# OJSDN Configuration Drift Detection

Research prototype for **out-of-band configuration drift detection and intent resynchronization via graph differentials**.

The system compares a versioned network intent (the desired state) with state collected from FRRouting (FRR) routers. It reports semantic drift, gathers evidence, applies deterministic safety rules, and produces a reviewable recommendation or patch proposal.

```text
Git/YAML intent + live FRR state
              ↓
       semantic graph diff
              ↓
       evidence and policy
              ↓
   rules/SLM recommendation
              ↓
    reviewable patch proposal
```

The runtime is proposal-only by default. It does not automatically change routers, topology, policy, or Git.

## Scope

Supported drift types include:

- static routes;
- interface MTU;
- BGP local preference;
- ACL and traffic-filter configuration;
- cosmetic configuration changes;
- operational-only changes that must not be treated as configuration drift.

The project evaluates detection and recommendation quality using precision, recall, F1, false alarms, report accuracy, decision time, and token overhead. `service_overwrite`, `reconciliation_time`, and automatic remediation are outside the active runtime scope because this prototype does not apply patches automatically.

The research inventory contains 40 scenarios (`S00`–`S39`). Repetition is an evaluation option, not a requirement for ordinary development or a live smoke check.

## Repository layout

```text
intent/                         desired network state
topology/                       Containerlab topology and FRR configuration
src/drift_detection/
  collector.py                  live-state collection
  parsers.py                    FRR output normalization
  graph.py, detector.py         intent/live graph construction and drift reports
  contracts.py, schemas/        versioned data contracts
  decision/                     policy checks, SLM adapter, patch proposals
  evaluation/                   fixture evaluation, comparators, metrics
  lab/                          bounded Containerlab/FRR operations
  cli.py                        command-line entry point
research/
  scenarios/                    canonical scenario manifest and lab adapters
  policies/                     lab policies
  fixtures/                     simulated evaluation data and ground truth
  generators/                   fixture generators
  scripts/                      parameterized lab runner
tests/                          unit/integration tests and small fixtures
docs/                           validation and experiment notes
```

`research/scenarios/scenario-manifest.json` is the canonical index for the 40 scenarios. The lab catalog and fixture catalog are two adapters for the same scenario IDs. `research/fixtures/contexts/` contains only cases that require a decision context; no-change and operational-only cases remain in the manifest and ground truth but do not need SLM context.

## Setup

Python 3.12 or newer is required.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e .
```

## Core workflow

The normal workflow is read-only and can use a collected state file:

```bash
# Collect live state from the selected baseline
.venv/bin/python -m drift_detection.cli collect \
  --baseline intent/ring-6-baseline.yml \
  --output artifacts/live_state.json

# Detect semantic drift
.venv/bin/python -m drift_detection.cli detect \
  --baseline intent/ring-6-baseline.yml \
  --observed artifacts/live_state.json \
  --format json \
  --output artifacts/drift.json

# Inspect graph relationships and evidence
.venv/bin/python -m drift_detection.cli analyze \
  --baseline intent/ring-6-baseline.yml \
  --observed artifacts/live_state.json \
  --output artifacts/relationships.json

# Produce a validated recommendation and a dry-run patch proposal
.venv/bin/python -m drift_detection.cli recommend \
  --baseline intent/ring-6-baseline.yml \
  --observed artifacts/live_state.json \
  --policy research/policies/policy-ring-6.yml \
  --output artifacts/decision
```

The default decision backend uses the local Ollama model `mistral:7b`. A deterministic rules backend is available for development and fixture evaluation. Missing or contradictory evidence results in `REVIEW_REQUIRED`; model output is never executed as a shell command.

## Fixture evaluation

Fixture evaluation processes recorded JSON data. It does not access or modify routers.

```bash
.venv/bin/python -m drift_detection.cli replay \
  --fixtures research/fixtures \
  --policy research/fixtures/policy.yml \
  --backend rules \
  --repetitions 1 \
  --output artifacts/fixture-evaluation
```

Decision-only evaluation can be run separately:

```bash
.venv/bin/python -m drift_detection.cli replay-decisions \
  --fixtures research/fixtures \
  --policy research/fixtures/policy.yml \
  --backend ollama \
  --model mistral:7b \
  --output artifacts/decision-evaluation
```

Fixture evidence is marked as simulated and must not be presented as proof of live network behavior. The 40-case inventory is for research evaluation; it is not an instruction to run a 40-case live batch during normal development.

## Live lab

The repository defines two six-router FRR rings:

```bash
containerlab deploy -t topology/ring-6.clab.yml
containerlab deploy -t topology/ring-6-plus-r1-r4.clab.yml
```

Inspect or destroy only the intended lab by topology file:

```bash
containerlab inspect -t topology/ring-6.clab.yml
containerlab destroy -t topology/ring-6.clab.yml --cleanup
```

Run one bounded smoke scenario only when the testbed is clean and the explicit apply flag is supplied:

```bash
.venv/bin/python -m drift_detection.cli smoke \
  --apply-scenario \
  --scenario research/scenarios/lab-scenarios.json \
  --scenario-id S03 \
  --baseline intent/ring-6-baseline.yml \
  --policy research/policies/policy-ring-6.yml \
  --repetitions 1 \
  --output artifacts/smoke-ring-6
```

Smoke injects a bounded change, collects evidence, runs detection and recommendation, restores the baseline, and verifies recovery. It produces a proposal only; it does not perform automatic remediation.

The second ring uses `ring-6-plus-r1-r4-baseline.yml`, `policy-ring-6-plus-r1-r4.yml`, and the `clab-drift-detection-extra` container prefix.

## Testing

Run the code test suite without contacting a live lab:

```bash
.venv/bin/python -m unittest discover -s tests -v
```

Live smoke results and fixture results must be reported separately. A successful fixture test does not prove that the Containerlab topology or FRR daemon state is healthy.

## Safety and limitations

- State collection distinguishes configuration from operational state.
- Graph inference does not claim forwarding or reachability without a real probe.
- The ground truth is independent of the SLM response.
- A valid intentional change may result in `PROPOSE_GIT_UPDATE`; a proven policy violation may result in `PROPOSE_REVERT`.
- Unknown, stale, contradictory, or insufficient evidence results in `REVIEW_REQUIRED`.
- Patch application, automatic router changes, production self-healing, service overwrite, and reconciliation-time measurement are not implemented.

See [`docs/validation.md`](docs/validation.md) and [`docs/experiment-results.md`](docs/experiment-results.md) for recorded validation notes and limitations.
