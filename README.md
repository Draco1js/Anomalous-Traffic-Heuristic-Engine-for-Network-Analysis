# AI Anomaly Detection Engine

Network-level anomaly detection product built around PCAP ingestion, Zeek log extraction, feature engineering, anomaly scoring, OpenRouter explanations, and a browser dashboard. The default runtime product name is `A.T.H.E.N.A.`, but it is configurable.

The first complete implementation targets repeatable PCAP analysis. The input layer also supports bounded live Zeek interface captures and continuous live monitor sessions that run repeated bounded Zeek capture segments.

## Current MVP

- Parse Zeek JSON logs.
- Run Zeek against uploaded PCAPs and bounded live interface captures.
- Run continuous live monitoring sessions as repeated bounded Zeek capture segments.
- Convert Zeek records into flow-level evidence and source-host-window behavioral features.
- Detect high-confidence repeated authentication-service bursts that TCP-state-only anomaly scoring can miss.
- Score flows with a deterministic baseline anomaly model.
- Load a trained host-window IsolationForest artifact or JSON rule artifact, with fallback behavior for missing default artifacts.
- Generate OpenRouter explanations with free models when configured, with a local fallback.
- Persist uploaded PCAPs, analysis jobs, and generated alerts in SQLite.
- Persist Zeek weird-log findings separately from ML alerts for packet-level evidence review.
- Support a Postgres-ready SQLAlchemy store and Redis/RQ analysis queue mode for Docker.
- Expose FastAPI endpoints for uploads, job execution/status, and alerts.
- Provide a React dashboard for PCAP upload, job status, alerts, and alert detail review.
- Include tests for parser, feature extraction, scoring, explanations, and pipeline orchestration.

## Quick Start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

Frontend:

```bash
cd frontend
pnpm install
pnpm test
pnpm run build
pnpm run dev
```

## API Surface

```text
GET  /health
GET  /model/status
POST /pcaps/upload
GET  /pcaps
GET  /pcaps/{pcap_id}
GET  /analysis/live-zeek/interfaces
POST /analysis/live-zeek/start
POST /analysis/live-zeek/monitors/start
GET  /analysis/live-zeek/monitors
GET  /analysis/live-zeek/monitors/{monitor_id}
POST /analysis/live-zeek/monitors/{monitor_id}/stop
POST /analysis/{pcap_id}/start
GET  /analysis/jobs
GET  /analysis/jobs/{job_id}
GET  /analysis/jobs/{job_id}/detail
GET  /alerts
GET  /alerts/{alert_id}
GET  /zeek-findings
GET  /metrics/summary
```

## Database Migrations

The SQLAlchemy/Postgres path is managed by Alembic. Apply migrations with:

```bash
DATABASE_URL=postgresql+psycopg://anomaly:anomaly@localhost:5432/anomaly alembic upgrade head
```

The app also upgrades the configured SQLAlchemy database to `head` on startup so Docker Compose environments come up with the expected schema.

## Model Training

The default model path points at deterministic JSON rules, not a trained dataset artifact. Those rules provide demo-safe baseline behavior for obvious Zeek evidence such as failed HTTP sessions with no server response, weird events, missed bytes, and unusual connection states.

To use a trained IsolationForest artifact, export `HostWindowFeature` rows and keep the generated feature manifest beside the model:

```bash
python -m ml.datasets.export_pcaps \
  --pcap tests/fixtures/pcaps/rat.pcap \
  --pcap-dir /path/to/CICIDS2017/PCAPs \
  --recursive \
  --output data/features/host_windows.jsonl \
  --feature-type host_window \
  --format jsonl \
  --window-seconds 60 \
  --logs-root data/zeek_logs/training \
  --skip-failed

python -m ml.datasets.export_features \
  --logs-dir data/zeek_logs/run-1 \
  --output data/features/host_windows.csv \
  --feature-type host_window \
  --format csv \
  --window-seconds 60 \
  --run-id run-1

python -m ml.training.train_isolation_forest \
  --input data/features/host_windows.csv \
  --output ml/artifacts/isolation_forest.joblib \
  --manifest-output ml/artifacts/feature_manifest.json \
  --window-seconds 60
```

For a final artifact after evaluation is complete, add `--train-all-runs` to fit every available run. Without that flag, the lexicographically final run is reserved for transformation validation.

Set `ANOMALY_MODEL_PATH=ml/artifacts/isolation_forest.joblib` to use the trained artifact. Non-JSON model artifacts require a compatible `feature_manifest.json` beside the model; missing or incompatible manifests fail clearly instead of guessing feature order.

Train the unsupervised IsolationForest primarily on known-benign host-window rows. For CICIDS2017, Monday is the best first training baseline; use attack days for validation, threshold tuning, and demo replay. The raw CICIDS PCAPs and generated Zeek logs are not required at runtime after training. Keep `ml/artifacts/isolation_forest.joblib`, `ml/artifacts/feature_manifest.json`, `ml/models/baseline_rules.json`, and enough exported feature data or scripts to reproduce the model.

For a larger normal baseline, `scripts/download_ctu_normal.sh` downloads the
CTU Normal 20–32 PCAP series into the ignored `datasets/ctu-normal/` directory.
These are real normal-user captures published by the Stratosphere Laboratory
Malware Capture Facility Project; retain the source attribution when reusing
them. Combine their exported host windows with CICIDS2017 Monday, which is the
benign-only CICIDS workday. Do not use MAWI as unqualified “benign” training
data: it is excellent backbone traffic, but the archive notes known probing and
MAWILab existed specifically to label anomalies within it.

Flow-level exports remain available for evidence review and debugging:

```bash
python -m ml.datasets.export_features \
  --logs-dir data/zeek_logs/run-1 \
  --output data/features/flow_features.jsonl \
  --feature-type flow
```

For Colab retraining, open `notebooks/retrain_isolation_forest_colab.ipynb`.

## How Detection Works

The detection path keeps packet parsing, behavioral detection, and analyst explanation as separate stages:

```text
PCAP or live interface
        |
        v
Zeek JSON logs (conn, dns, http, ssl, weird)
        |
        v
Flow features and source-host 60-second windows
        |
        v
IsolationForest score + high-confidence behavioral checks
        |
        v
Persisted alert with representative Zeek evidence
        |
        v
OpenRouter explanation or deterministic local explanation
```

### Zeek output

The model does not consume packets directly. `ZeekRunner` executes Zeek with JSON logging enabled and the parser reads supported `conn`, `dns`, `http`, `ssl`, and `weird` records. A connection record contains fields such as timestamp, source/destination IP and port, protocol, service, duration, byte counts, packet counts, and connection state.

Zeek findings are separate from ML alerts. Findings such as `bad_TCP_checksum` or `data_before_established` come directly from `weird.log` and can exist even when the behavioral model considers a host window normal.

### Model input

The trained artifact uses one `HostWindowFeature` observation per source IP per 60-second window. Candidate inputs include:

- Connection volume, unique destinations, ports, and services.
- Failed, rejected, short, and zero-response connection ratios.
- Origin/response byte volumes and their ratio.
- Duration and interarrival statistics.
- DNS volume, uniqueness, NXDOMAIN ratio, query length/entropy, TXT ratio, and DNS-to-connection ratio.
- HTTP and Zeek weird-event counts.

Source IP, run ID, and window timestamps are retained as identifiers but are not numeric model inputs. Before fitting, feature selection removes missing-heavy, constant, and highly correlated columns; learns fill values; and applies configured `log1p` transformations. The exact selected feature order and preprocessing state are saved in `ml/artifacts/feature_manifest.json` and replayed during inference.

### Training

The trainer fits a scikit-learn `IsolationForest` with 200 trees, a deterministic random seed, and a default contamination value of `0.05`. IsolationForest is unsupervised: it learns which combinations of behaviors are common in the supplied baseline and isolates unusual observations with shorter random-tree paths.

The training code negates scikit-learn's `score_samples` output so larger raw values mean more anomalous behavior:

```python
raw_anomaly_score = -model.score_samples(feature_matrix)
raw_threshold = percentile(training_raw_scores, 95)
is_anomaly = raw_anomaly_score >= raw_threshold
```

The contamination value determines the threshold percentile; it does not mean the output is a probability. Training should primarily use known-benign traffic. For CICIDS2017, Monday is the preferred baseline, while attack days should be reserved for evaluation and threshold tuning.

The current held-out run verifies that the learned feature transformation can be replayed, but the trainer does not yet calculate labeled precision, recall, or F1 metrics.

### Raw and API model output

The direct model output is one floating-point `score_samples` value per source-host window. The application negates that value, compares it with the saved raw threshold, and normalizes it against the training score range for display:

```python
display_score = (raw_score - training_score_min) / (training_score_max - training_score_min)
```

The normalized score is not attack probability or model confidence. The API exposes an `AnomalyResult`:

```json
{
  "flow_id": "10.20.0.102:1318333920-1318333980",
  "score": 0.3359,
  "threshold": 0.4585,
  "is_anomaly": false,
  "severity": "low",
  "reasons": [
    "source-host window stayed within trained IsolationForest baseline"
  ],
  "run_id": "capture-name",
  "source_ip": "10.20.0.102",
  "window_start": 1318333920,
  "window_end": 1318333980
}
```

Reasons are supporting heuristics generated by comparing transformed feature values with saved training-set 95th percentiles. They are not native IsolationForest feature attributions.

Only anomalous results become ML alerts. Since a model result describes a host window rather than one connection, the pipeline attaches a representative Zeek flow from that window, preferring flows with weird events and higher byte volume.

The runtime also applies a narrow behavioral check for repeated short, low-volume connections to a single authentication endpoint. This catches credential-guessing patterns such as Zeek's FTP brute-force fixture even when all TCP connections have the successful `SF` state. It is an inference policy result, not an IsolationForest probability, and its reason explicitly identifies the behavioral detector.

### Zeek btest security regression corpus

The complete upstream Zeek `testing/btest/Traces` fixture directory is downloaded only under the ignored `datasets/` tree. `ml.evaluation.zeek_btest_corpus` conservatively selects explicitly attack-named captures and adversarial parser/evasion fixtures, decompresses supported fixtures, runs Zeek, scores the trained model, applies behavioral checks, and counts Zeek findings:

```bash
python -m ml.evaluation.zeek_btest_corpus \
  --traces-root datasets/zeek-btest-upstream/testing/btest/Traces \
  --model ml/artifacts/isolation_forest.joblib \
  --output data/reports/zeek_btest_security.json
```

The current inventory contains 95 security-oriented fixtures: 23 explicitly attack-named captures and 72 adversarial robustness fixtures. All 95 process successfully. The combined Zeek/model/behavioral pipeline surfaces 62 (65.3%); the FTP brute-force fixture produces two critical behavioral alerts, while SSH guessing produces a behavioral alert plus Zeek findings.

These files are a Zeek unit/regression corpus, not a labeled benign training dataset. They are intentionally used for attack regression and gap analysis rather than fitted into the IsolationForest normal baseline: fitting known attacks as normal examples would make the unsupervised model less sensitive to them. Single-flow payload exploits that produce neither a Zeek finding nor unusual traffic shape require a dedicated Zeek signature or a labeled payload-aware detector; an anomaly score alone cannot honestly identify every known CVE.

A small, tracked upload-ready subset lives in
`tests/fixtures/pcaps/zeek_btest/`. Its README identifies benign protocol
fixtures, expected-positive attack fixtures, and payload-specific negative
regression cases. The full upstream Zeek checkout remains ignored.

### LLM stage

The LLM does not detect anomalies and does not receive the raw PCAP. For each alert, the pipeline builds a bounded explanation context containing the complete source-host window, observed connection and HTTP rates, endpoint concentration, failed/short/zero-response ratios, a representative flow sample, correlated Zeek findings, model score/threshold/reasons, and original-scale comparisons with the trained feature p95 values.

Before OpenRouter is called, deterministic context logic assigns a cautious traffic category such as `possible single-source HTTP DoS`, `possible distributed HTTP DoS`, or `possible TCP port scan`. The distinction is evidence-based: a single observed source is never presented as DDoS. The selected OpenRouter model explains this supplied assessment but does not choose a different attack label or change alert severity. Its structured response includes a summary, grounded evidence, plausible benign alternatives, limitations, and recommended actions. Grounded evidence stored with the alert is derived by the application from the supplied context rather than accepted blindly from generated prose.

If OpenRouter is disabled, unconfigured, unavailable, rate-limited, or returns invalid JSON, the same context drives a deterministic local explanation. The stored explanation exposes `provider`, `model`, `used_fallback`, and a sanitized `failure_reason`, so the dashboard makes it clear whether OpenRouter actually ran.

In both cases the explanation is advisory. Zeek supplies packet-derived evidence, the IsolationForest makes the anomaly decision, and the LLM turns those results into analyst-facing language.

### Runtime artifacts

The trained model and its preprocessing manifest are intentionally committed because they are small enough for normal Git use:

```text
ml/artifacts/isolation_forest.joblib
ml/artifacts/feature_manifest.json
```

Raw PCAPs, exported training rows, and generated Zeek logs remain ignored. Set `ANOMALY_MODEL_PATH=ml/artifacts/isolation_forest.joblib` to activate the committed model.

The committed final artifact was fitted on 32,653 source-host windows: the
existing complete local PCAP/Zeek corpus plus 2,772 new windows from the CTU
Normal 20–32 series. It records 40 run identifiers, uses 24 selected features,
and was trained at `0.05` contamination with `--train-all-runs`.

Against the previous artifact, the promoted model reduced alerts on the unseen
CTU normal set from 8.15% to 4.98%; CICIDS2017 Monday moved from 2.96% to 3.39%.
Combined Zeek/model/behavioral coverage of the 95-fixture security regression
set remained 62/95. The 6% threshold candidate was rejected because its CTU
normal alert rate rose to 9.42%.

## Environment

Copy `.env.example` to `.env` and set `OPENROUTER_API_KEY` when hosted explanations are needed. The default `OPENROUTER_MODEL=openrouter/free` lets OpenRouter select an available free model that supports the structured-output request. Set `OPENROUTER_MODEL` to a specific OpenRouter model slug when deterministic model selection matters. Free-model availability and rate limits are controlled by OpenRouter. Do not commit `.env`.

Set `APP_NAME`, `VITE_APP_NAME`, and `VITE_APP_SUBTITLE` to rename the backend API and frontend UI without code changes.

Set `ANALYSIS_QUEUE_MODE=sync` for local synchronous execution, or `ANALYSIS_QUEUE_MODE=redis` when running the Docker Compose backend and worker.

## Docker

```bash
docker compose up --build
```

The dashboard is served on `http://localhost:5173`, and the backend API is available on `http://localhost:8000`.

Bounded live captures can be started through the dashboard or API:

```bash
curl http://localhost:8000/analysis/live-zeek/interfaces

curl -X POST http://localhost:8000/analysis/live-zeek/start \
  -H "Content-Type: application/json" \
  -d '{"interface":"eth0","duration_seconds":60}'
```

Continuous live monitoring creates repeated bounded capture jobs until stopped:

```bash
curl -X POST http://localhost:8000/analysis/live-zeek/monitors/start \
  -H "Content-Type: application/json" \
  -d '{"interface":"eth0","segment_seconds":60}'

curl -X POST http://localhost:8000/analysis/live-zeek/monitors/{monitor_id}/stop
```

While a live job is running, Zeek log changes are parsed and scored approximately
every two seconds. The job detail, flow and host-window features, Zeek findings,
and model alerts are persisted as partial results and update in the dashboard
without waiting for the capture segment to end. Final job completion replaces
the partial snapshot without duplicating security events. A new alert is shown
before any LLM latency, then the same live event is updated when its explanation
is available.

Run the Docker demo E2E test against the Compose stack with:

```bash
RUN_DOCKER_E2E=1 pytest tests/e2e/test_docker_compose_demo.py
```

Security defaults:
- PCAP uploads are extension-checked, size-limited, stored with randomized sanitized filenames, and executed asynchronously through the worker path under Docker.
- API and frontend responses include defensive security headers.
- CORS origins, trusted hosts, upload size, and database pool settings are environment-configurable.

## Roadmap

See `docs/srs_and_timeline.md` for the SRS/timeline and `docs/implementation_plan.md` for the implementation plan.
