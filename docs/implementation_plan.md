# Anomaly Detection Engine Implementation Plan

## Objective

Deliver a browser-based network anomaly detection product, currently defaulting to `A.T.H.E.N.A.`, that accepts PCAP files, runs bounded and continuous live Zeek monitoring, extracts Zeek logs, builds flow-level evidence and source-host-window features, scores anomalies, and explains alerts with OpenRouter free models or a local fallback.

## Current Implementation Baseline

1. `PcapInputSource` validates `.pcap` and `.pcapng` files.
2. `LiveZeekInputSource` describes bounded live interface captures using the same pipeline contract as PCAP inputs.
3. `ZeekRunner` runs Zeek for PCAP inputs and bounded `live_zeek` interface captures when Zeek is installed.
4. Zeek JSON logs are parsed into `ZeekRecord` objects.
5. Feature engineering converts `conn`, `dns`, `http`, and `weird` records into `FlowFeature` evidence and `HostWindowFeature` behavioral observations.
6. `BaselineAnomalyModel` provides deterministic scoring when trained artifacts are unavailable.
7. `OpenRouterExplainer` uses OpenRouter's free-model router with a structured JSON contract and protocol context lookup when configured, and falls back to local structured explanations otherwise.
8. SQLite persists uploaded PCAPs, analysis jobs, and anomaly alerts for the local MVP.
9. FastAPI exposes `/health`, `/pcaps/upload`, `/pcaps`, `/pcaps/{pcap_id}`, `/analysis/{pcap_id}/start`, bounded live capture endpoints, continuous live monitor endpoints, `/analysis/jobs/{job_id}`, `/analysis/jobs/{job_id}/detail`, `/alerts`, `/alerts/{alert_id}`, `/zeek-findings`, and `/metrics/summary`.
10. `load_anomaly_model` loads a trained IsolationForest artifact, a JSON rule artifact, or deterministic fallback behavior.
11. SQLAlchemy store support allows the same persistence contract to run against Postgres in Docker.
12. Redis/RQ queue support lets the API enqueue PCAP or bounded live analysis jobs and lets `backend.app.workers.run_worker` execute them.
13. React dashboard supports PCAP upload, bounded live capture start, analysis start, recent job polling, alert listing, alert detail review, and compact operational charts.
14. Upload handling enforces safe filenames, bounded file size, security headers, configurable CORS/trusted hosts, and Postgres pool settings.
15. PCAP, job, and alert list APIs are paginated; dashboard job history is loaded from the server, and `/metrics/summary` provides aggregate counts.
16. SQLAlchemy/Postgres schema management uses Alembic migrations with an initial indexed schema.
17. IsolationForest training and inference are available behind the current anomaly model interface using source-host-window rows and a saved feature manifest.
18. Zeek JSON logs can be converted to flow JSONL for evidence review or host-window CSV/JSONL for local and Colab retraining.
19. A deterministic DNS-query PCAP fixture validates Zeek parsing and Docker Compose end-to-end analysis.
20. Runtime product naming is configurable with `APP_NAME`, `VITE_APP_NAME`, and `VITE_APP_SUBTITLE`.
21. Zeek weird-log findings are persisted as first-class evidence records, exposed through `/zeek-findings`, and shown separately from ML alerts in the dashboard.
22. Continuous live monitor sessions can start repeated live Zeek capture jobs, be stopped from the API/dashboard, and keep each segment available as normal job detail.

## Next Implementation Steps

1. Harden continuous live monitoring with process supervision and restart recovery.
2. Add model evaluation metrics once labeled or benchmark datasets exist.
3. Tune IsolationForest thresholds on CICIDS2017 or CTU-13 host-window exports.
4. Add explicit auth and role-based access controls before exposing the app beyond trusted local/demo networks.

## Live Zeek Monitoring

Live monitoring now has a bounded runner/source pair, durable live analysis jobs, and continuous monitor sessions that repeatedly create bounded segment jobs.

1. Keep `NetworkInput.kind == "live_zeek"` for interface-based monitoring.
2. `ZeekRunner` can start Zeek against a validated interface for a bounded capture duration and parse generated JSON logs.
3. Reuse `parse_zeek_json_log`, `build_flow_features`, `build_host_window_features`, anomaly scoring, alert generation, and explanations.
4. Store monitor-generated jobs with `input_metadata.monitor_session_id`.
5. Store live alerts with source metadata `{ "interface": "eth0" }`.
6. Add dashboard filters for `input_kind` and `monitor_session_id`.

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
