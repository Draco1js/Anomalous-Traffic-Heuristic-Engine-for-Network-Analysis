# AI Anomaly Detection Engine SRS And Timeline

## Product Naming

The runtime product name must be configurable instead of hard-coded.

Default name: `A.T.H.E.N.A.`

Expanded name: Anomalous Traffic Heuristic Engine for Network Analysis.

Configuration:

1. Backend API title uses `APP_NAME`, defaulting to `A.T.H.E.N.A.`.
2. Frontend UI uses `VITE_APP_NAME`, defaulting to `A.T.H.E.N.A.`.
3. Frontend subtitle uses `VITE_APP_SUBTITLE`, defaulting to `Network operations dashboard`.

## Project Description

The system captures network traffic or accepts manual PCAP captures, uses Zeek to convert packets into structured network logs, detects behavioral anomalies with machine learning, and uses an LLM to produce concise human-readable explanations for detected threats.

## Architecture

1. Ingestion Layer: Zeek converts PCAP traffic into structured logs such as `conn.log`, `dns.log`, `http.log`, and `weird.log`.
2. ML Pipeline: Zeek records are converted into flow-level evidence plus fixed-window source-host behavioral features. The behavioral rows are scored with unsupervised anomaly models, without relying on signature-based detection.
3. LLM Explanation Layer: Anomaly features are passed through a structured explanation prompt with OpenRouter free-model support and deterministic local fallback.
4. Application Layer: FastAPI orchestrates uploads, analysis jobs, persistence, and alerts; React visualizes traffic summary, alert feed, job history, severity metrics, LLM text, and flow evidence.

## Functional Requirements Status

1. Network Parsing Layer
   Status: Partial.
   Complete: PCAP upload, Zeek JSON log extraction, Zeek parser, deterministic PCAP fixture, supplied sample PCAP fixtures, Docker E2E PCAP analysis, bounded `live_zeek` interface capture runner, live analysis API/job path, segment-based continuous live monitor sessions, persisted Zeek findings, dashboard live capture controls.
   Remaining: process-supervised live monitoring restart recovery and live-source filters.

2. ML Layer
   Status: Mostly complete for POC.
   Complete: flow-level evidence extraction, 60-second source-host-window feature extraction, deterministic baseline, JSON rule artifact, IsolationForest training/inference artifact with feature manifest, dataset export, Colab retraining notebook.
   Remaining: threshold tuning on CICIDS2017/CTU-13, evaluation metrics, optional autoencoder.

3. LLM Layer
   Status: Mostly complete for POC.
   Complete: OpenRouter integration, strict structured JSON response contract, protocol context lookup, deterministic local structured fallback.
   Remaining: richer RAG/context sources and latency benchmark.

4. Dashboard Layer
   Status: Partial.
   Complete: PCAP upload, bounded live capture, continuous live monitor start/stop controls, job history, alert feed, Zeek findings feed, severity summary, operational charts, alert detail, explanation text, flow evidence, host-window evidence, raw Zeek record review.
   Remaining: model evaluation metrics and live source filters.

5. Security And Operations
   Status: Partial.
   Complete: upload size limit, filename sanitization, defensive headers, trusted hosts, CORS config, Postgres pooling, Alembic migrations, Redis/RQ worker.
   Remaining: auth/RBAC before non-local deployment, rate limiting, production secret management.

## Five Week Execution Plan

| Week | Member A: Data & AI Engineer | Member B: Full-Stack & Security Engineer | Milestone |
| --- | --- | --- | --- |
| 1 | Acquire CICIDS2017/CTU-13 PCAPs, identify `conn.log` features, create mock/generated data. | Configure Zeek locally/Docker, export Zeek JSON logs, scaffold FastAPI services. | Zeek outputs JSON from sample PCAP; dev repo structure locked. |
| 2 | Build host-window preprocessing, train IsolationForest/autoencoder candidate, save artifact, feature manifest, and inference class. | Create SQLite/Postgres schema, alert/job APIs, background worker. | Reproducible anomaly scores and persisted alerts through API. |
| 3 | Implement OpenRouter/local LLM explanation layer, structured prompt contract, protocol context lookup. | Build React dashboard, alert list, severity indicators, metrics charts, React Query API state. | Explanations and dashboard render dummy and real anomalies. |
| 4 | Connect ML output to LLM prompt trigger and optimize prompt payloads. | Wire Zeek output to backend parser, worker pipeline, alert detail view. | PCAP upload generates Zeek logs, ML alert, LLM explanation, DB row, and UI update. |
| 5 | Tune thresholds, benchmark LLM latency, add inference/preprocessing tests. | Docker Compose packaging, UI polish, edge cases, deployment docs. | Dockerized POC with reproducible demo script and handover docs. |

## Current Alignment

Completed from the target plan:

1. Week 1 core setup: Zeek PCAP path, bounded live Zeek runner path, JSON log parsing, service-oriented backend structure.
2. Week 2 core engine: SQLite/Postgres stores, migrations, API endpoints, Redis/RQ worker, host-window IsolationForest artifact path with saved feature manifest.
3. Week 3 UI/LLM: React dashboard plus OpenRouter/fallback structured explanation support exist.
4. Week 4 PCAP E2E: Docker Compose E2E test confirms real PCAP upload, Zeek extraction, worker execution, and completed job.
5. Week 5 partial packaging: Docker Compose, docs, tests, security headers, persisted Zeek findings, segment-based continuous monitoring, and dashboard evidence review exist.

Highest priority remaining work:

1. Live monitoring restart recovery and dashboard source filters.
2. Model evaluation panels.
3. Threshold tuning on standard datasets.
4. Auth/RBAC and rate limiting for any non-local deployment.
