export type JobStatus = "queued" | "running" | "completed" | "failed";
export type Severity = "low" | "medium" | "high" | "critical";
export type FindingSeverity = "informational" | "warning";
export type LiveMonitorStatus = "running" | "stopping" | "stopped" | "failed";

export interface PcapRecord {
  id: string;
  filename: string;
  path: string;
  created_at: string;
}

export interface AnalysisJob {
  id: string;
  pcap_id: string | null;
  input_kind?: "pcap" | "live_zeek";
  input_location?: string;
  display_name?: string;
  input_metadata?: Record<string, unknown>;
  status: JobStatus;
  error: string | null;
  total_records: number;
  total_flows: number;
  created_at: string;
  updated_at: string;
  queue_job_id?: string;
}

export interface LiveAnalysisRequest {
  interface: string;
  duration_seconds: number;
}

export interface LiveMonitorRequest {
  interface: string;
  segment_seconds: number;
}

export interface LiveMonitorSession {
  id: string;
  interface: string;
  segment_seconds: number;
  max_segments: number | null;
  status: LiveMonitorStatus;
  error: string | null;
  jobs_started: number;
  created_at: string;
  updated_at: string;
  stopped_at: string | null;
}

export interface CaptureInterfaces {
  interfaces: string[];
}

export interface MetricsSummary {
  pcaps: number;
  jobs: number;
  active_jobs: number;
  failed_jobs: number;
  alerts: number;
  critical_alerts: number;
  zeek_findings: number;
  live_monitors: number;
  active_monitors: number;
}

export interface ModelStatus {
  configured_path: string;
  source: "configured" | "default";
  exists: boolean;
  healthy: boolean;
  model_type: string;
  model_version?: string | number | null;
  observation_type: string | null;
  mode: "rule_baseline" | "trained_isolation_forest" | "fallback" | "unavailable";
  threshold?: number | null;
  raw_threshold?: number | null;
  window_seconds?: number | null;
  rule_count?: number;
  selected_features: string[];
  training: Record<string, unknown> | null;
  error: string | null;
}

export interface FlowEvidence {
  flow_id: string;
  timestamp: number;
  source_ip: string;
  destination_ip: string;
  source_port: number;
  destination_port: number;
  protocol: string;
  service: string;
  connection_state: string;
  duration: number;
  origin_bytes: number;
  response_bytes: number;
  total_bytes: number;
  outbound_inbound_ratio: number;
  missed_bytes: number;
  origin_packets: number;
  response_packets: number;
  total_packets: number;
  dns_query_count: number;
  http_event_count: number;
  weird_event_count: number;
}

export interface ZeekRecord {
  log_type: string;
  fields: Record<string, unknown>;
}

export interface ZeekFinding {
  id: string;
  job_id: string;
  log_type: string;
  name: string;
  source: string;
  timestamp: number | null;
  uid: string | null;
  notice: boolean;
  severity: FindingSeverity;
  record: ZeekRecord;
  created_at: string;
}

export interface AnalysisDetail {
  input: {
    kind: string;
    location: string;
    display_name: string;
    metadata: Record<string, unknown>;
  } | null;
  zeek_logs: string[];
  zeek_records: ZeekRecord[];
  zeek_findings: Array<Record<string, unknown>>;
  flow_features: FlowEvidence[];
  host_window_features: Array<Record<string, unknown>>;
  alert_count: number;
  finding_count: number;
  is_partial?: boolean;
}

export interface AlertRecord {
  id: string;
  job_id: string;
  flow_id: string;
  severity: Severity;
  score: number;
  flow: FlowEvidence;
  anomaly: {
    flow_id: string;
    score: number;
    threshold: number;
    is_anomaly: boolean;
    severity: Severity;
    reasons: string[];
    run_id?: string | null;
    window_start?: number | null;
    window_end?: number | null;
    source_ip?: string | null;
  };
  explanation: {
    provider: string;
    model: string;
    text: string;
    used_fallback: boolean;
    category?: string;
    summary?: string;
    evidence?: string[];
    recommended_actions?: string[];
    protocol_context?: string[];
    benign_alternatives?: string[];
    limitations?: string[];
    context_summary?: Record<string, unknown>;
    failure_reason?: string | null;
  } | null;
  created_at: string;
}

export interface JobDetail extends AnalysisJob {
  alerts: AlertRecord[];
  zeek_findings: ZeekFinding[];
  analysis_detail: AnalysisDetail;
}
