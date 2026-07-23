import type {
  AlertRecord,
  AnalysisJob,
  CaptureInterfaces,
  JobDetail,
  LiveAnalysisRequest,
  LiveMonitorRequest,
  LiveMonitorSession,
  MetricsSummary,
  ModelStatus,
  PcapRecord,
  ZeekFinding,
} from "../types";

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? "";

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${path}`, options);
  if (!response.ok) {
    let detail = response.statusText;
    try {
      const payload = (await response.json()) as { detail?: string };
      detail = payload.detail ?? detail;
    } catch {
      detail = response.statusText;
    }
    throw new Error(detail);
  }
  return (await response.json()) as T;
}

export function listPcaps(): Promise<PcapRecord[]> {
  return request<PcapRecord[]>("/pcaps?limit=50");
}

export function uploadPcap(file: File): Promise<PcapRecord> {
  const body = new FormData();
  body.append("file", file);
  return request<PcapRecord>("/pcaps/upload", {
    method: "POST",
    body,
  });
}

export function startAnalysis(pcapId: string): Promise<AnalysisJob> {
  return request<AnalysisJob>(`/analysis/${pcapId}/start`, {
    method: "POST",
  });
}

export function startLiveAnalysis(payload: LiveAnalysisRequest): Promise<AnalysisJob> {
  return request<AnalysisJob>("/analysis/live-zeek/start", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export function listCaptureInterfaces(): Promise<CaptureInterfaces> {
  return request<CaptureInterfaces>("/analysis/live-zeek/interfaces");
}

export function listLiveMonitors(): Promise<LiveMonitorSession[]> {
  return request<LiveMonitorSession[]>("/analysis/live-zeek/monitors?limit=50");
}

export function startLiveMonitor(payload: LiveMonitorRequest): Promise<LiveMonitorSession> {
  return request<LiveMonitorSession>("/analysis/live-zeek/monitors/start", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export function stopLiveMonitor(monitorId: string): Promise<LiveMonitorSession> {
  return request<LiveMonitorSession>(`/analysis/live-zeek/monitors/${monitorId}/stop`, {
    method: "POST",
  });
}

export function getJob(jobId: string): Promise<AnalysisJob> {
  return request<AnalysisJob>(`/analysis/jobs/${jobId}`);
}

export function getJobDetail(jobId: string): Promise<JobDetail> {
  return request<JobDetail>(`/analysis/jobs/${jobId}/detail`);
}

export function listJobs(): Promise<AnalysisJob[]> {
  return request<AnalysisJob[]>("/analysis/jobs?limit=50");
}

export function listAlerts(): Promise<AlertRecord[]> {
  return request<AlertRecord[]>("/alerts?limit=50");
}

export function listZeekFindings(): Promise<ZeekFinding[]> {
  return request<ZeekFinding[]>("/zeek-findings?limit=50");
}

export function getAlert(alertId: string): Promise<AlertRecord> {
  return request<AlertRecord>(`/alerts/${alertId}`);
}

export function getMetricsSummary(): Promise<MetricsSummary> {
  return request<MetricsSummary>("/metrics/summary");
}

export function getModelStatus(): Promise<ModelStatus> {
  return request<ModelStatus>("/model/status");
}
