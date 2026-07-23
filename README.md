# AI Anomaly Detection Engine

Network-level anomaly detection product built around PCAP ingestion, Zeek log extraction, feature engineering, anomaly scoring, Gemini explanations, and a browser dashboard. The default runtime product name is `A.T.H.E.N.A.`, but it is configurable.

The first complete implementation targets repeatable PCAP analysis. The input layer also supports bounded live Zeek interface captures and continuous live monitor sessions that run repeated bounded Zeek capture segments.

## Current MVP

- Parse Zeek JSON logs.
- Run Zeek against uploaded PCAPs and bounded live interface captures.
- Run continuous live monitoring sessions as repeated bounded Zeek capture segments.
- Convert Zeek records into flow-level evidence and source-host-window behavioral features.
- Score flows with a deterministic baseline anomaly model.
- Load a trained host-window IsolationForest artifact or JSON rule artifact, with fallback behavior for missing default artifacts.
- Generate Gemini explanations when configured, with a local fallback.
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

Set `ANOMALY_MODEL_PATH=ml/artifacts/isolation_forest.joblib` to use the trained artifact. Non-JSON model artifacts require a compatible `feature_manifest.json` beside the model; missing or incompatible manifests fail clearly instead of guessing feature order.

Train the unsupervised IsolationForest primarily on known-benign host-window rows. For CICIDS2017, Monday is the best first training baseline; use attack days for validation, threshold tuning, and demo replay. The raw CICIDS PCAPs and generated Zeek logs are not required at runtime after training. Keep `ml/artifacts/isolation_forest.joblib`, `ml/artifacts/feature_manifest.json`, `ml/models/baseline_rules.json`, and enough exported feature data or scripts to reproduce the model.

Flow-level exports remain available for evidence review and debugging:

```bash
python -m ml.datasets.export_features \
  --logs-dir data/zeek_logs/run-1 \
  --output data/features/flow_features.jsonl \
  --feature-type flow
```

For Colab retraining, open `notebooks/retrain_isolation_forest_colab.ipynb`.

## Environment

Copy `.env.example` to `.env` and set `GEMINI_API_KEY` when Gemini explanations are needed. Do not commit `.env`.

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
