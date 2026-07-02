export type JobStatus = "queued" | "running" | "completed" | "failed";
export type Severity = "low" | "medium" | "high" | "critical";

export interface PcapRecord {
  id: string;
  filename: string;
  path: string;
  created_at: string;
}

export interface AnalysisJob {
  id: string;
  pcap_id: string;
  status: JobStatus;
  error: string | null;
  total_records: number;
  total_flows: number;
  created_at: string;
  updated_at: string;
  queue_job_id?: string;
}

export interface MetricsSummary {
  pcaps: number;
  jobs: number;
  active_jobs: number;
  failed_jobs: number;
  alerts: number;
  critical_alerts: number;
}

export interface FlowEvidence {
  flow_id: string;
  source_ip: string;
  destination_ip: string;
  protocol: string;
  service: string;
  duration: number;
  origin_bytes: number;
  response_bytes: number;
  missed_bytes: number;
  dns_query_count: number;
  http_event_count: number;
  weird_event_count: number;
  unique_destination_ports: number;
  connection_state: string;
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
  };
  explanation: {
    provider: string;
    model: string;
    text: string;
    used_fallback: boolean;
  } | null;
  created_at: string;
}
