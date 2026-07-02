import React, { useMemo, useRef, useState } from "react";
import { QueryClient, QueryClientProvider, useMutation, useQueries, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock3,
  Database,
  FileSearch,
  Loader2,
  Play,
  RefreshCw,
  ShieldAlert,
  UploadCloud,
  XCircle,
} from "lucide-react";
import { getAlert, getJob, listAlerts, listPcaps, startAnalysis, uploadPcap } from "./api/client";
import type { AlertRecord, AnalysisJob, JobStatus, PcapRecord, Severity } from "./types";
import "./style.css";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
});

function Dashboard() {
  const queryClient = useQueryClient();
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [selectedPcapId, setSelectedPcapId] = useState<string | null>(null);
  const [recentJobIds, setRecentJobIds] = useState<string[]>([]);
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const pcapsQuery = useQuery({ queryKey: ["pcaps"], queryFn: listPcaps });
  const alertsQuery = useQuery({ queryKey: ["alerts"], queryFn: listAlerts, refetchInterval: 5000 });
  const selectedAlertQuery = useQuery({
    queryKey: ["alert", selectedAlertId],
    queryFn: () => getAlert(selectedAlertId as string),
    enabled: selectedAlertId !== null,
  });

  const jobQueries = useQueries({
    queries: recentJobIds.map((jobId) => ({
      queryKey: ["job", jobId],
      queryFn: () => getJob(jobId),
      refetchInterval: (query: { state: { data?: AnalysisJob } }) => {
        const status = query.state.data?.status;
        return status === "queued" || status === "running" ? 1500 : false;
      },
    })),
  });

  const jobs = jobQueries.map((query) => query.data).filter(Boolean) as AnalysisJob[];
  const pcaps = pcapsQuery.data ?? [];
  const alerts = alertsQuery.data ?? [];
  const selectedPcap = pcaps.find((pcap) => pcap.id === selectedPcapId) ?? pcaps[0] ?? null;

  const uploadMutation = useMutation({
    mutationFn: uploadPcap,
    onSuccess: (pcap) => {
      setSelectedPcapId(pcap.id);
      setNotice(`${pcap.filename} uploaded`);
      void queryClient.invalidateQueries({ queryKey: ["pcaps"] });
    },
    onError: (error) => setNotice(error instanceof Error ? error.message : "Upload failed"),
  });

  const startMutation = useMutation({
    mutationFn: startAnalysis,
    onSuccess: (job) => {
      setRecentJobIds((current) => [job.id, ...current.filter((id) => id !== job.id)].slice(0, 8));
      setNotice(`Analysis job ${job.status}`);
      void queryClient.invalidateQueries({ queryKey: ["alerts"] });
      void queryClient.invalidateQueries({ queryKey: ["job", job.id] });
    },
    onError: (error) => setNotice(error instanceof Error ? error.message : "Analysis failed to start"),
  });

  const summary = useMemo(() => buildSummary(pcaps, alerts, jobs), [pcaps, alerts, jobs]);

  function handleFileChange(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    if (!file.name.endsWith(".pcap") && !file.name.endsWith(".pcapng")) {
      setNotice("Only .pcap and .pcapng files are supported");
      return;
    }
    uploadMutation.mutate(file);
  }

  return (
    <main className="app-shell">
      <header className="topbar">
        <div>
          <h1>Anomaly Detection Engine</h1>
          <p>Network traffic analysis dashboard</p>
        </div>
        <div className="status-pill" title="Backend health is checked through data requests">
          <Activity size={18} aria-hidden="true" />
          API connected
        </div>
      </header>

      {notice ? (
        <div className="notice" role="status">
          <span>{notice}</span>
          <button className="icon-button" type="button" onClick={() => setNotice(null)} aria-label="Dismiss notice">
            <XCircle size={18} aria-hidden="true" />
          </button>
        </div>
      ) : null}

      <section className="metrics-grid" aria-label="Analysis summary">
        <Metric label="PCAPs" value={summary.pcaps} icon={<Database size={20} />} />
        <Metric label="Alerts" value={summary.alerts} icon={<ShieldAlert size={20} />} />
        <Metric label="Critical" value={summary.critical} icon={<AlertTriangle size={20} />} tone="danger" />
        <Metric label="Active Jobs" value={summary.activeJobs} icon={<Clock3 size={20} />} />
      </section>

      <section className="workspace">
        <div className="primary-column">
          <section className="panel upload-panel">
            <div>
              <h2>PCAP Intake</h2>
              <p>{selectedPcap ? selectedPcap.filename : "No PCAP selected"}</p>
            </div>
            <div className="actions">
              <input
                ref={fileInputRef}
                className="file-input"
                type="file"
                accept=".pcap,.pcapng"
                onChange={handleFileChange}
                data-testid="pcap-input"
              />
              <button type="button" className="secondary-button" onClick={() => fileInputRef.current?.click()}>
                <UploadCloud size={18} aria-hidden="true" />
                Upload
              </button>
              <button
                type="button"
                disabled={!selectedPcap || startMutation.isPending}
                onClick={() => selectedPcap && startMutation.mutate(selectedPcap.id)}
              >
                {startMutation.isPending ? <Loader2 className="spin" size={18} aria-hidden="true" /> : <Play size={18} aria-hidden="true" />}
                Analyze
              </button>
            </div>
          </section>

          <section className="panel">
            <PanelHeader
              title="Recent PCAPs"
              action={
                <button className="icon-button" type="button" onClick={() => void pcapsQuery.refetch()} aria-label="Refresh PCAPs">
                  <RefreshCw size={18} aria-hidden="true" />
                </button>
              }
            />
            <div className="list-table">
              {pcaps.length ? (
                pcaps.map((pcap) => (
                  <button
                    key={pcap.id}
                    type="button"
                    className={`row-button ${selectedPcap?.id === pcap.id ? "selected" : ""}`}
                    onClick={() => setSelectedPcapId(pcap.id)}
                  >
                    <FileSearch size={18} aria-hidden="true" />
                    <span className="row-main">
                      <strong>{pcap.filename}</strong>
                      <small>{formatDate(pcap.created_at)}</small>
                    </span>
                  </button>
                ))
              ) : (
                <EmptyState text={pcapsQuery.isLoading ? "Loading PCAPs" : "No PCAPs uploaded"} />
              )}
            </div>
          </section>

          <section className="panel">
            <PanelHeader title="Analysis Jobs" />
            <div className="job-list">
              {jobs.length ? jobs.map((job) => <JobItem key={job.id} job={job} />) : <EmptyState text="No recent jobs in this browser session" />}
            </div>
          </section>
        </div>

        <div className="secondary-column">
          <section className="panel alerts-panel">
            <PanelHeader
              title="Alerts"
              action={
                <button className="icon-button" type="button" onClick={() => void alertsQuery.refetch()} aria-label="Refresh alerts">
                  <RefreshCw size={18} aria-hidden="true" />
                </button>
              }
            />
            <div className="alert-table">
              {alerts.length ? (
                alerts.map((alert) => (
                  <button
                    type="button"
                    key={alert.id}
                    className={`alert-row ${selectedAlertId === alert.id ? "selected" : ""}`}
                    onClick={() => setSelectedAlertId(alert.id)}
                  >
                    <SeverityBadge severity={alert.severity} />
                    <span className="alert-flow">{alert.flow.source_ip}{" -> "}{alert.flow.destination_ip}</span>
                    <span className="score">{Math.round(alert.score * 100)}%</span>
                  </button>
                ))
              ) : (
                <EmptyState text={alertsQuery.isLoading ? "Loading alerts" : "No alerts recorded"} />
              )}
            </div>
          </section>

          <section className="panel detail-panel">
            <PanelHeader title="Alert Detail" />
            {selectedAlertQuery.data ? (
              <AlertDetail alert={selectedAlertQuery.data} />
            ) : selectedAlertQuery.isLoading ? (
              <EmptyState text="Loading alert detail" />
            ) : (
              <EmptyState text="Select an alert" />
            )}
          </section>
        </div>
      </section>
    </main>
  );
}

function Metric({ label, value, icon, tone }: { label: string; value: number; icon: React.ReactNode; tone?: "danger" }) {
  return (
    <div className={`metric-card ${tone ?? ""}`}>
      <div className="metric-icon">{icon}</div>
      <div>
        <span>{label}</span>
        <strong>{value}</strong>
      </div>
    </div>
  );
}

function PanelHeader({ title, action }: { title: string; action?: React.ReactNode }) {
  return (
    <div className="panel-header">
      <h2>{title}</h2>
      {action}
    </div>
  );
}

function JobItem({ job }: { job: AnalysisJob }) {
  return (
    <div className="job-item">
      <StatusIcon status={job.status} />
      <div>
        <strong>{job.status}</strong>
        <small>{job.total_flows} flows / {job.total_records} records</small>
        {job.error ? <em>{job.error}</em> : null}
      </div>
    </div>
  );
}

function StatusIcon({ status }: { status: JobStatus }) {
  if (status === "completed") return <CheckCircle2 className="success" size={18} aria-hidden="true" />;
  if (status === "failed") return <XCircle className="danger-text" size={18} aria-hidden="true" />;
  return <Loader2 className="spin" size={18} aria-hidden="true" />;
}

function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`severity ${severity}`}>{severity}</span>;
}

function AlertDetail({ alert }: { alert: AlertRecord }) {
  return (
    <div className="detail-stack">
      <div className="detail-head">
        <SeverityBadge severity={alert.severity} />
        <strong>{Math.round(alert.score * 100)}% score</strong>
      </div>
      <dl className="evidence-grid">
        <div>
          <dt>Source</dt>
          <dd>{alert.flow.source_ip}</dd>
        </div>
        <div>
          <dt>Destination</dt>
          <dd>{alert.flow.destination_ip}</dd>
        </div>
        <div>
          <dt>Protocol</dt>
          <dd>{alert.flow.protocol}</dd>
        </div>
        <div>
          <dt>Service</dt>
          <dd>{alert.flow.service}</dd>
        </div>
        <div>
          <dt>Duration</dt>
          <dd>{alert.flow.duration}s</dd>
        </div>
        <div>
          <dt>Weird Events</dt>
          <dd>{alert.flow.weird_event_count}</dd>
        </div>
      </dl>
      <div>
        <h3>Reasons</h3>
        <ul className="reason-list">
          {alert.anomaly.reasons.map((reason) => (
            <li key={reason}>{reason}</li>
          ))}
        </ul>
      </div>
      <div>
        <h3>Explanation</h3>
        <p className="explanation">{alert.explanation?.text ?? "No explanation stored"}</p>
      </div>
    </div>
  );
}

function EmptyState({ text }: { text: string }) {
  return <div className="empty-state">{text}</div>;
}

function buildSummary(pcaps: PcapRecord[], alerts: AlertRecord[], jobs: AnalysisJob[]) {
  return {
    pcaps: pcaps.length,
    alerts: alerts.length,
    critical: alerts.filter((alert) => alert.severity === "critical").length,
    activeJobs: jobs.filter((job) => job.status === "queued" || job.status === "running").length,
  };
}

function formatDate(value: string) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  }).format(date);
}

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <Dashboard />
    </QueryClientProvider>
  );
}
