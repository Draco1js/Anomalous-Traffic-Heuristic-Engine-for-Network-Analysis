# Anomaly Detection Engine Implementation Plan

## Objective

Deliver a browser-based network anomaly detection product, currently defaulting to `CLOVE`, that accepts PCAP files first, extracts Zeek logs, builds flow-level features, scores anomalies, explains alerts with Gemini or a local fallback, and leaves a clear extension point for live Zeek monitoring.

## Current Implementation Baseline

1. `PcapInputSource` validates `.pcap` and `.pcapng` files.
2. `LiveZeekInputSource` reserves the future live monitoring contract.
3. `ZeekRunner` runs Zeek for PCAP inputs when Zeek is installed.
4. Zeek JSON logs are parsed into `ZeekRecord` objects.
5. Feature engineering converts `conn`, `dns`, `http`, and `weird` records into `FlowFeature` evidence and `HostWindowFeature` behavioral observations.
6. `BaselineAnomalyModel` provides deterministic scoring when trained artifacts are unavailable.
7. `GeminiExplainer` uses Gemini when configured and falls back to local explanations otherwise.
8. SQLite persists uploaded PCAPs, analysis jobs, and anomaly alerts for the local MVP.
9. FastAPI exposes `/health`, `/pcaps/upload`, `/pcaps`, `/pcaps/{pcap_id}`, `/analysis/{pcap_id}/start`, `/analysis/jobs/{job_id}`, `/alerts`, and `/alerts/{alert_id}`.
10. `load_anomaly_model` loads a trained IsolationForest artifact, a JSON rule artifact, or deterministic fallback behavior.
11. SQLAlchemy store support allows the same persistence contract to run against Postgres in Docker.
12. Redis/RQ queue support lets the API enqueue analysis jobs and lets `backend.app.workers.run_worker` execute them.
13. React dashboard supports PCAP upload, analysis start, recent job polling, alert listing, and alert detail review.
14. Upload handling enforces safe filenames, bounded file size, security headers, configurable CORS/trusted hosts, and Postgres pool settings.
15. PCAP, job, and alert list APIs are paginated; dashboard job history is loaded from the server, and `/metrics/summary` provides aggregate counts.
16. SQLAlchemy/Postgres schema management uses Alembic migrations with an initial indexed schema.
17. IsolationForest training and inference are available behind the current anomaly model interface using source-host-window rows and a saved feature manifest.
18. Zeek JSON logs can be converted to flow JSONL for evidence review or host-window CSV/JSONL for local and Colab retraining.
19. A deterministic DNS-query PCAP fixture validates Zeek parsing and Docker Compose end-to-end analysis.
20. Runtime product naming is configurable with `APP_NAME`, `VITE_APP_NAME`, and `VITE_APP_SUBTITLE`.

## Next Implementation Steps

1. Add dashboard charts and model metrics once model evaluation data exists.
2. Add live Zeek runner implementation using the existing `NetworkInput` contract.
3. Add a stricter structured LLM JSON prompt contract with protocol context lookup.
4. Tune IsolationForest thresholds on CICIDS2017 or CTU-13 host-window exports.
5. Add explicit auth and role-based access controls before exposing the app beyond trusted local/demo networks.

## Live Zeek Monitoring Accommodation

Live monitoring should be added as a new runner/source pair:

1. Keep `NetworkInput.kind == "live_zeek"` for interface-based monitoring.
2. Implement a `LiveZeekRunner` that starts Zeek against an interface and tails JSON logs.
3. Reuse `parse_zeek_json_log`, `build_flow_features`, `build_host_window_features`, anomaly scoring, alert generation, and explanations.
4. Add job mode `continuous` for live analysis, separate from PCAP job mode `batch`.
5. Store live alerts with source metadata `{ "interface": "eth0" }`.
6. Add dashboard filters for `input_kind`.

## Testing Requirements

Every change must include tests for:

1. Input validation.
2. Zeek parser behavior.
3. Feature extraction.
4. Model scoring.
5. LLM fallback behavior.
6. Pipeline orchestration.
7. API endpoints.

## Demo Acceptance Criteria

1. `pytest` passes.
2. `/health` returns `{"status": "ok"}`.
3. Non-PCAP upload is rejected.
4. Fake-runner pipeline test creates an alert and explanation.
5. Docker image can start the API.
6. Zeek-backed PCAP analysis works inside the Docker image once a real PCAP is mounted or uploaded.
7. `RUN_DOCKER_E2E=1 pytest tests/e2e/test_docker_compose_demo.py` completes against Docker Compose.
