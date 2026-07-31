import React, { useEffect, useMemo, useRef, useState } from "react";
import { QueryClient, QueryClientProvider, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock3,
  Database,
  Loader2,
  Moon,
  Play,
  RefreshCw,
  ShieldAlert,
  Square,
  Sun,
  UploadCloud,
  XCircle,
} from "lucide-react";
import {
  getAlert,
  getJobDetail,
  getMetricsSummary,
  getModelStatus,
  listAlerts,
  listCaptureInterfaces,
  listZeekFindings,
  listJobs,
  listLiveMonitors,
  listPcaps,
  startAnalysis,
  startLiveAnalysis,
  startLiveMonitor,
  stopLiveMonitor,
  uploadPcap,
} from "./api/client";
import { APP_NAME, APP_SUBTITLE } from "./config";
import type {
  AlertRecord,
  AnalysisJob,
  JobDetail,
  JobStatus,
  LiveMonitorSession,
  MetricsSummary,
  ModelStatus,
  Severity,
  ZeekFinding,
} from "./types";
import "./style.css";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
});

type Theme = "light" | "dark";
type SelectedEvent = { kind: "alert"; id: string } | { kind: "finding"; id: string } | null;
type SecurityEvent =
  | { kind: "alert"; id: string; created_at: string; alert: AlertRecord }
  | { kind: "finding"; id: string; created_at: string; finding: ZeekFinding };

function Dashboard() {
  const queryClient = useQueryClient();
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [selectedPcapId, setSelectedPcapId] = useState<string | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<SelectedEvent>(null);
  const [selectedJobId, setSelectedJobId] = useState<string | null>(null);
  const [followLiveJobs, setFollowLiveJobs] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [liveInterface, setLiveInterface] = useState("");
  const [liveDuration, setLiveDuration] = useState(60);
  const [theme, setTheme] = useState<Theme>(() => initialTheme());

  useEffect(() => {
    document.title = APP_NAME;
  }, []);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    saveTheme(theme);
  }, [theme]);

  const pcapsQuery = useQuery({ queryKey: ["pcaps"], queryFn: listPcaps });
  const jobsQuery = useQuery({
    queryKey: ["jobs"],
    queryFn: listJobs,
    refetchInterval: (query) => {
      const jobs = query.state.data ?? [];
      return jobs.some((job) => job.status === "queued" || job.status === "running") ? 1500 : 5000;
    },
  });
  const alertsQuery = useQuery({
    queryKey: ["alerts"],
    queryFn: listAlerts,
    refetchInterval: () => hasActiveJobs(jobsQuery.data) ? 1500 : 5000,
  });
  const zeekFindingsQuery = useQuery({
    queryKey: ["zeek-findings"],
    queryFn: listZeekFindings,
    refetchInterval: () => hasActiveJobs(jobsQuery.data) ? 1500 : 5000,
  });
  const metricsQuery = useQuery({ queryKey: ["metrics"], queryFn: getMetricsSummary, refetchInterval: 5000 });
  const interfacesQuery = useQuery({ queryKey: ["capture-interfaces"], queryFn: listCaptureInterfaces });
  const liveMonitorsQuery = useQuery({ queryKey: ["live-monitors"], queryFn: listLiveMonitors, refetchInterval: 5000 });
  const modelStatusQuery = useQuery({ queryKey: ["model-status"], queryFn: getModelStatus, refetchInterval: 30000 });
  const selectedAlertQuery = useQuery({
    queryKey: ["alert", selectedEvent?.kind === "alert" ? selectedEvent.id : null],
    queryFn: () => getAlert(selectedEvent?.id as string),
    enabled: selectedEvent?.kind === "alert",
    refetchInterval: () => hasActiveJobs(jobsQuery.data) ? 1500 : false,
  });
  const selectedJobQuery = useQuery({
    queryKey: ["job-detail", selectedJobId],
    queryFn: () => getJobDetail(selectedJobId as string),
    enabled: selectedJobId !== null,
    refetchInterval: (query) => {
      const job = query.state.data;
      return job?.status === "queued" || job?.status === "running" ? 1500 : false;
    },
  });

  const jobs = jobsQuery.data ?? [];
  const pcaps = pcapsQuery.data ?? [];
  const alerts = alertsQuery.data ?? [];
  const zeekFindings = zeekFindingsQuery.data ?? [];
  const liveMonitors = liveMonitorsQuery.data ?? [];
  const captureInterfaces = interfacesQuery.data?.interfaces ?? [];
  const selectedPcap = pcaps.find((pcap) => pcap.id === selectedPcapId) ?? pcaps[0] ?? null;
  const selectedFinding = selectedEvent?.kind === "finding"
    ? zeekFindings.find((finding) => finding.id === selectedEvent.id) ?? null
    : null;
  const securityEvents = useMemo(() => buildSecurityEvents(alerts, zeekFindings), [alerts, zeekFindings]);

  useEffect(() => {
    if (captureInterfaces.length && !captureInterfaces.includes(liveInterface)) {
      setLiveInterface(captureInterfaces[0]);
    }
  }, [captureInterfaces, liveInterface]);

  useEffect(() => {
    if (!jobs.length) return;
    const activeLiveJob = followLiveJobs
      ? jobs.find((job) => job.input_kind === "live_zeek" && (job.status === "queued" || job.status === "running"))
      : null;
    if (activeLiveJob && activeLiveJob.id !== selectedJobId) {
      setSelectedJobId(activeLiveJob.id);
    } else if (!selectedJobId || (!followLiveJobs && !jobs.some((job) => job.id === selectedJobId))) {
      setSelectedJobId(jobs[0].id);
    }
  }, [followLiveJobs, jobs, selectedJobId]);

  useEffect(() => {
    if (!securityEvents.length) return;
    if (!selectedEvent || !securityEvents.some((event) => event.kind === selectedEvent.kind && event.id === selectedEvent.id)) {
      const event = securityEvents[0];
      setSelectedEvent({ kind: event.kind, id: event.id });
    }
  }, [securityEvents, selectedEvent]);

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
      setFollowLiveJobs(false);
      setSelectedJobId(job.id);
      prependJob(queryClient, job);
      setNotice(`Analysis job ${job.status}`);
      void queryClient.invalidateQueries({ queryKey: ["jobs"] });
      void queryClient.invalidateQueries({ queryKey: ["metrics"] });
      void queryClient.invalidateQueries({ queryKey: ["alerts"] });
      void queryClient.invalidateQueries({ queryKey: ["zeek-findings"] });
    },
    onError: (error) => setNotice(error instanceof Error ? error.message : "Analysis failed to start"),
  });

  const liveMutation = useMutation({
    mutationFn: startLiveAnalysis,
    onSuccess: (job) => {
      setFollowLiveJobs(true);
      setSelectedJobId(job.id);
      prependJob(queryClient, job);
      setNotice(`Live capture job ${job.status}`);
      void queryClient.invalidateQueries({ queryKey: ["jobs"] });
      void queryClient.invalidateQueries({ queryKey: ["metrics"] });
      void queryClient.invalidateQueries({ queryKey: ["alerts"] });
      void queryClient.invalidateQueries({ queryKey: ["zeek-findings"] });
    },
    onError: (error) => setNotice(error instanceof Error ? error.message : "Live capture failed to start"),
  });

  const liveMonitorMutation = useMutation({
    mutationFn: startLiveMonitor,
    onSuccess: (monitor) => {
      setFollowLiveJobs(true);
      setNotice(`Live monitor ${monitor.status}`);
      void queryClient.invalidateQueries({ queryKey: ["live-monitors"] });
      void queryClient.invalidateQueries({ queryKey: ["jobs"] });
      void queryClient.invalidateQueries({ queryKey: ["metrics"] });
    },
    onError: (error) => setNotice(error instanceof Error ? error.message : "Live monitor failed to start"),
  });

  const stopMonitorMutation = useMutation({
    mutationFn: stopLiveMonitor,
    onSuccess: (monitor) => {
      setNotice(`Live monitor ${monitor.status}`);
      void queryClient.invalidateQueries({ queryKey: ["live-monitors"] });
      void queryClient.invalidateQueries({ queryKey: ["metrics"] });
    },
    onError: (error) => setNotice(error instanceof Error ? error.message : "Live monitor stop failed"),
  });

  const summary = useMemo(
    () => buildSummary(metricsQuery.data, pcaps.length, alerts.length, zeekFindings.length, liveMonitors, jobs),
    [metricsQuery.data, pcaps.length, alerts.length, zeekFindings.length, liveMonitors, jobs],
  );
  const isRefreshing =
    pcapsQuery.isFetching
    || jobsQuery.isFetching
    || alertsQuery.isFetching
    || zeekFindingsQuery.isFetching
    || liveMonitorsQuery.isFetching
    || metricsQuery.isFetching
    || modelStatusQuery.isFetching
    || selectedAlertQuery.isFetching
    || selectedJobQuery.isFetching;

  function refreshDashboard() {
    void Promise.all([
      pcapsQuery.refetch(),
      jobsQuery.refetch(),
      alertsQuery.refetch(),
      zeekFindingsQuery.refetch(),
      liveMonitorsQuery.refetch(),
      metricsQuery.refetch(),
      modelStatusQuery.refetch(),
      interfacesQuery.refetch(),
      selectedEvent?.kind === "alert" ? selectedAlertQuery.refetch() : Promise.resolve(),
      selectedJobId ? selectedJobQuery.refetch() : Promise.resolve(),
    ]);
  }

  function selectSecurityEvent(event: SecurityEvent) {
    setFollowLiveJobs(false);
    setSelectedEvent({ kind: event.kind, id: event.id });
    setSelectedJobId(event.kind === "alert" ? event.alert.job_id : event.finding.job_id);
  }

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
        <div className="brand-block">
          <h1>{APP_NAME}</h1>
          <p>{APP_SUBTITLE}</p>
        </div>
        <div className="topbar-actions">
          <button className="icon-button" type="button" onClick={refreshDashboard} aria-label="Refresh dashboard" title="Refresh dashboard">
            <RefreshCw className={isRefreshing ? "spin" : undefined} size={18} aria-hidden="true" />
          </button>
          <button
            className="theme-toggle"
            type="button"
            onClick={() => setTheme((current) => (current === "dark" ? "light" : "dark"))}
            aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} mode`}
            title={`Switch to ${theme === "dark" ? "light" : "dark"} mode`}
          >
            {theme === "dark" ? <Sun size={18} aria-hidden="true" /> : <Moon size={18} aria-hidden="true" />}
          </button>
          <div className="status-pill" title="Backend health is checked through data requests">
            <Activity size={18} aria-hidden="true" />
            API connected
          </div>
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
        <Metric label="ML Alerts" value={summary.alerts} icon={<ShieldAlert size={20} />} />
        <Metric label="Zeek Findings" value={summary.zeekFindings} icon={<ShieldAlert size={20} />} />
        <Metric label="ML Critical" value={summary.critical} icon={<AlertTriangle size={20} />} tone="danger" />
        <Metric label="Active Jobs" value={summary.activeJobs} icon={<Clock3 size={20} />} />
        <Metric label="Live Monitors" value={summary.activeMonitors} icon={<Activity size={20} />} />
      </section>

      <section className="panel insights-panel" aria-label="Operational charts">
        <PanelHeader title="Operations Overview" />
        <div className="insights-grid">
          <SeverityChart alerts={alerts} />
          <JobHealthChart jobs={jobs} />
          <ScoreChart alerts={alerts} />
          <ModelStatusBlock status={modelStatusQuery.data} isLoading={modelStatusQuery.isLoading} error={modelStatusQuery.error} />
        </div>
      </section>

      <section className="workspace">
        <div className="capture-stack">
          <section className="panel upload-panel">
            <div className="upload-copy">
              <h2>PCAP Intake</h2>
              <p title={selectedPcap?.filename}>{selectedPcap ? selectedPcap.filename : "No PCAP selected"}</p>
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

          <section className="panel live-panel">
            <PanelHeader title="Live Zeek" />
            <div className="live-controls">
              <label>
                <span>Interface</span>
                <select
                  value={liveInterface}
                  disabled={interfacesQuery.isLoading || captureInterfaces.length === 0}
                  onChange={(event) => setLiveInterface(event.target.value)}
                >
                  {captureInterfaces.length ? (
                    captureInterfaces.map((interfaceName) => (
                      <option key={interfaceName} value={interfaceName}>{interfaceName}</option>
                    ))
                  ) : (
                    <option value="">{interfacesQuery.isLoading ? "Loading interfaces" : "No interfaces available"}</option>
                  )}
                </select>
              </label>
              <label>
                <span>Seconds</span>
                <input
                  type="number"
                  min={1}
                  max={3600}
                  value={liveDuration}
                  onChange={(event) => setLiveDuration(clampDuration(event.target.value))}
                />
              </label>
              <button
                type="button"
                aria-label="Start live Zeek capture"
                disabled={liveMutation.isPending || !liveInterface.trim()}
                onClick={() => liveMutation.mutate({ interface: liveInterface.trim(), duration_seconds: liveDuration })}
              >
                {liveMutation.isPending ? <Loader2 className="spin" size={18} aria-hidden="true" /> : <Activity size={18} aria-hidden="true" />}
                Capture Once
              </button>
              <button
                type="button"
                aria-label="Start continuous live Zeek monitor"
                disabled={liveMonitorMutation.isPending || !liveInterface.trim()}
                onClick={() => liveMonitorMutation.mutate({ interface: liveInterface.trim(), segment_seconds: liveDuration })}
              >
                {liveMonitorMutation.isPending ? <Loader2 className="spin" size={18} aria-hidden="true" /> : <Play size={18} aria-hidden="true" />}
                Monitor
              </button>
            </div>
            <div className="monitor-list">
              {liveMonitors.length ? (
                liveMonitors.map((monitor) => (
                  <MonitorItem
                    key={monitor.id}
                    monitor={monitor}
                    stopPending={stopMonitorMutation.isPending}
                    onStop={() => stopMonitorMutation.mutate(monitor.id)}
                  />
                ))
              ) : (
                <EmptyState text={liveMonitorsQuery.isLoading ? "Loading live monitors" : "No live monitors recorded"} />
              )}
            </div>
          </section>
        </div>

        <div className="linked-panels" aria-label="Analysis jobs and selected scan detail">
          <section className="panel list-panel">
            <PanelHeader
              title="Analysis Jobs"
              action={
                <button className="icon-button" type="button" onClick={refreshDashboard} aria-label="Refresh analysis jobs">
                  <RefreshCw size={18} aria-hidden="true" />
                </button>
              }
            />
            <div className="job-list">
              {jobs.length ? (
                jobs.map((job) => (
                  <JobItem
                    key={job.id}
                    job={job}
                    selected={selectedJobId === job.id}
                    onSelect={() => {
                      setFollowLiveJobs(false);
                      setSelectedJobId(job.id);
                    }}
                  />
                ))
              ) : (
                <EmptyState text={jobsQuery.isLoading ? "Loading jobs" : "No analysis jobs recorded"} />
              )}
            </div>
          </section>

          <section className="panel detail-panel">
            <PanelHeader title="Selected Scan Detail" />
            {selectedJobQuery.data ? (
              <ScanDetail job={selectedJobQuery.data} />
            ) : selectedJobQuery.isLoading ? (
              <EmptyState text="Loading scan detail" />
            ) : selectedJobQuery.isError ? (
              <EmptyState text={`Scan detail unavailable: ${errorMessage(selectedJobQuery.error)}`} />
            ) : (
              <EmptyState text="Select an analysis job" />
            )}
          </section>
        </div>

        <div className="linked-panels" aria-label="Security events and selected event detail">
          <section className="panel alerts-panel list-panel">
            <PanelHeader
              title="Security Events"
              action={
                <button className="icon-button" type="button" onClick={refreshDashboard} aria-label="Refresh security events">
                  <RefreshCw size={18} aria-hidden="true" />
                </button>
              }
            />
            <div className="alert-table">
              {securityEvents.length ? (
                securityEvents.map((event) => (
                  <SecurityEventRow
                    key={`${event.kind}-${event.id}`}
                    event={event}
                    selected={selectedEvent?.kind === event.kind && selectedEvent.id === event.id}
                    onSelect={() => selectSecurityEvent(event)}
                  />
                ))
              ) : (
                <EmptyState text={alertsQuery.isLoading || zeekFindingsQuery.isLoading ? "Loading security events" : "No security events recorded"} />
              )}
            </div>
          </section>

          <section className="panel detail-panel">
            <PanelHeader title="Selected Event Detail" />
            {selectedEvent?.kind === "finding" && selectedFinding ? (
              <FindingDetail finding={selectedFinding} />
            ) : selectedAlertQuery.data ? (
              <AlertDetail alert={selectedAlertQuery.data} />
            ) : selectedAlertQuery.isLoading ? (
              <EmptyState text="Loading event detail" />
            ) : (
              <EmptyState text="Select a security event" />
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

function SourceLabel({ source }: { source: "Zeek" | "ML model" | "LLM" }) {
  const tone = source.startsWith("LLM") ? "llm" : source === "ML model" ? "ml" : "zeek";
  return <span className={`source-label ${tone}`} aria-hidden="true">{source}</span>;
}

function SourcedHeading({ children, source }: { children: React.ReactNode; source: "Zeek" | "ML model" | "LLM" }) {
  return (
    <h3 className="sourced-heading">
      <span>{children}</span>
      <SourceLabel source={source} />
    </h3>
  );
}

function SeverityChart({ alerts }: { alerts: AlertRecord[] }) {
  const counts = countBySeverity(alerts);
  const rows: Array<[Severity, number]> = [
    ["critical", counts.critical],
    ["high", counts.high],
    ["medium", counts.medium],
    ["low", counts.low],
  ];
  const max = Math.max(1, ...rows.map(([, count]) => count));
  return (
    <div className="chart-block">
      <SourcedHeading source="ML model">Severity Mix</SourcedHeading>
      <div className="bar-list">
        {rows.map(([severity, count]) => (
          <ChartBar key={severity} label={severity} value={count} max={max} tone={severity} />
        ))}
      </div>
    </div>
  );
}

function JobHealthChart({ jobs }: { jobs: AnalysisJob[] }) {
  const rows: Array<[JobStatus, number]> = [
    ["completed", jobs.filter((job) => job.status === "completed").length],
    ["failed", jobs.filter((job) => job.status === "failed").length],
    ["running", jobs.filter((job) => job.status === "running").length],
    ["queued", jobs.filter((job) => job.status === "queued").length],
  ];
  const max = Math.max(1, ...rows.map(([, count]) => count));
  return (
    <div className="chart-block">
      <h3>Job Health</h3>
      <div className="bar-list">
        {rows.map(([status, count]) => (
          <ChartBar key={status} label={status} value={count} max={max} tone={status === "failed" ? "critical" : "low"} />
        ))}
      </div>
    </div>
  );
}

function ScoreChart({ alerts }: { alerts: AlertRecord[] }) {
  const rows = [
    ["90-100", alerts.filter((alert) => alert.score >= 0.9).length],
    ["75-89", alerts.filter((alert) => alert.score >= 0.75 && alert.score < 0.9).length],
    ["50-74", alerts.filter((alert) => alert.score >= 0.5 && alert.score < 0.75).length],
    ["0-49", alerts.filter((alert) => alert.score < 0.5).length],
  ] as const;
  const max = Math.max(1, ...rows.map(([, count]) => count));
  return (
    <div className="chart-block">
      <SourcedHeading source="ML model">Score Bands</SourcedHeading>
      <div className="bar-list">
        {rows.map(([label, count]) => (
          <ChartBar key={label} label={label} value={count} max={max} tone={label === "90-100" ? "critical" : "medium"} />
        ))}
      </div>
    </div>
  );
}

function ModelStatusBlock({ status, isLoading, error }: { status?: ModelStatus; isLoading: boolean; error: unknown }) {
  const mode = status ? modelModeLabel(status) : isLoading ? "Loading" : "Unavailable";
  const detail = status ? modelDetail(status) : error ? errorMessage(error) : "Model status unavailable";
  const featureCount = status?.selected_features.length ?? 0;
  return (
    <div className={`chart-block model-status-block ${status && !status.healthy ? "unhealthy" : ""}`}>
      <SourcedHeading source="ML model">Detection Model</SourcedHeading>
      <div className="model-status">
        <div>
          <span>Mode</span>
          <strong>{mode}</strong>
        </div>
        <div>
          <span>Observation</span>
          <strong>{status?.observation_type ?? "unknown"}</strong>
        </div>
        <div>
          <span>Features</span>
          <strong>{featureCount}</strong>
        </div>
      </div>
      <p title={detail}>{detail}</p>
    </div>
  );
}

function ChartBar({ label, value, max, tone }: { label: string; value: number; max: number; tone: Severity }) {
  const width = `${Math.max(4, Math.round((value / max) * 100))}%`;
  return (
    <div className="chart-row">
      <span>{label}</span>
      <div className="bar-track" aria-hidden="true">
        <div className={`bar-fill ${tone}`} style={{ width }} />
      </div>
      <strong>{value}</strong>
    </div>
  );
}

function JobItem({ job, selected, onSelect }: { job: AnalysisJob; selected: boolean; onSelect: () => void }) {
  const errorSummary = job.error ? summarizeJobError(job.error) : null;
  const title = job.display_name || (job.input_kind === "live_zeek" ? `live:${job.input_location}` : "PCAP analysis");
  return (
    <button
      type="button"
      className={`job-item ${selected ? "selected" : ""}`}
      aria-current={selected ? "true" : undefined}
      onClick={onSelect}
    >
      <StatusIcon status={job.status} />
      <div>
        <strong>{job.status}</strong>
        <span>{title}</span>
        <small>{job.total_flows} flows / {job.total_records} records</small>
        {errorSummary ? <em title={job.error ?? undefined}>{errorSummary}</em> : null}
      </div>
    </button>
  );
}

function MonitorItem({ monitor, stopPending, onStop }: { monitor: LiveMonitorSession; stopPending: boolean; onStop: () => void }) {
  const canStop = monitor.status === "running" || monitor.status === "stopping";
  return (
    <div className="monitor-item">
      <StatusIcon status={monitor.status === "failed" ? "failed" : monitor.status === "stopped" ? "completed" : "running"} />
      <div>
        <strong>{monitor.status}</strong>
        <span>{monitor.interface} · every {monitor.segment_seconds}s · {monitor.jobs_started} jobs</span>
        {monitor.error ? <em>{summarizeJobError(monitor.error)}</em> : null}
      </div>
      <button
        className="icon-button"
        type="button"
        disabled={!canStop || stopPending}
        onClick={onStop}
        aria-label={`Stop live monitor on ${monitor.interface}`}
        title={`Stop live monitor on ${monitor.interface}`}
      >
        {stopPending && canStop ? <Loader2 className="spin" size={18} aria-hidden="true" /> : <Square size={16} aria-hidden="true" />}
      </button>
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

function FindingBadge({ severity }: { severity: ZeekFinding["severity"] }) {
  return <span className={`finding-severity ${severity}`}>{severity}</span>;
}

function SecurityEventRow({ event, selected, onSelect }: { event: SecurityEvent; selected: boolean; onSelect: () => void }) {
  if (event.kind === "alert") {
    const alert = event.alert;
    return (
      <button
        type="button"
        className={`alert-row ${selected ? "selected" : ""}`}
        aria-current={selected ? "true" : undefined}
        onClick={onSelect}
      >
        <SeverityBadge severity={alert.severity} />
        <span className="alert-flow"><SourceLabel source="ML model" /> {alert.flow.source_ip}{" -> "}{alert.flow.destination_ip}</span>
        <span className="score">{alert.score.toFixed(3)}</span>
      </button>
    );
  }
  const finding = event.finding;
  return (
    <button
      type="button"
      className={`alert-row ${selected ? "selected" : ""}`}
      aria-current={selected ? "true" : undefined}
      onClick={onSelect}
    >
      <FindingBadge severity={finding.severity} />
      <span className="alert-flow"><SourceLabel source="Zeek" /> {finding.name}</span>
      <span className="score">{finding.source}</span>
    </button>
  );
}

function AlertDetail({ alert }: { alert: AlertRecord }) {
  return (
    <div className="detail-stack">
      <div className="detail-head">
        <SeverityBadge severity={alert.severity} />
        <strong>Anomaly score {alert.score.toFixed(4)} · threshold {alert.anomaly.threshold.toFixed(4)}</strong>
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
        <SourcedHeading source="ML model">Reasons</SourcedHeading>
        <ul className="reason-list">
          {alert.anomaly.reasons.map((reason) => (
            <li key={reason}>{reason}</li>
          ))}
        </ul>
      </div>
      <div>
        <SourcedHeading source="LLM">Explanation</SourcedHeading>
        <p className="explanation-meta">
          {alert.explanation
            ? `${alert.explanation.provider}/${alert.explanation.model}${
                alert.explanation.used_fallback ? " · local fallback" : ""
              }`
            : "No explanation provider"}
        </p>
        {alert.explanation?.category ? <p><strong>{alert.explanation.category}</strong></p> : null}
        <p className="explanation">{alert.explanation?.text ?? "No explanation stored"}</p>
        {alert.explanation?.failure_reason ? (
          <p className="explanation-warning">Fallback reason: {alert.explanation.failure_reason}</p>
        ) : null}
        {alert.explanation?.context_summary ? (
          <ExplanationContextSummary context={alert.explanation.context_summary} />
        ) : null}
        {alert.explanation?.evidence?.length ? (
          <ExplanationList title="Grounded evidence" items={alert.explanation.evidence} />
        ) : null}
        {alert.explanation?.benign_alternatives?.length ? (
          <ExplanationList title="Benign alternatives" items={alert.explanation.benign_alternatives} />
        ) : null}
        {alert.explanation?.limitations?.length ? (
          <ExplanationList title="Limitations" items={alert.explanation.limitations} />
        ) : null}
        {alert.explanation?.recommended_actions?.length ? (
          <ExplanationList title="Recommended actions" items={alert.explanation.recommended_actions} />
        ) : null}
      </div>
      <div>
        <SourcedHeading source="Zeek">Flow Evidence</SourcedHeading>
        <pre className="evidence-json" aria-label="Alert flow evidence JSON">{JSON.stringify(alert.flow, null, 2)}</pre>
      </div>
      <div>
        <SourcedHeading source="ML model">Anomaly Result</SourcedHeading>
        <pre className="evidence-json" aria-label="Alert anomaly result JSON">{JSON.stringify(alert.anomaly, null, 2)}</pre>
      </div>
    </div>
  );
}

function ExplanationList({ title, items }: { title: string; items: string[] }) {
  return (
    <div className="explanation-section">
      <strong>{title}</strong>
      <ul className="reason-list">
        {items.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
    </div>
  );
}

function ExplanationContextSummary({ context }: { context: Record<string, unknown> }) {
  const rows = [
    ["Connections", context.connection_count],
    ["Connections/s", context.connections_per_second],
    ["HTTP events", context.http_event_count],
    ["HTTP events/s", context.http_events_per_second],
    ["Failed", context.failed_connection_count],
    ["Observed span", context.observed_span_seconds == null ? null : `${context.observed_span_seconds}s`],
    ["Destination", context.dominant_destination_ip],
    ["Port", context.dominant_destination_port],
    ["Sources", context.sources_targeting_dominant_endpoint],
  ].filter((row): row is [string, unknown] => row[1] !== undefined && row[1] !== null);

  if (!rows.length) return null;
  return (
    <div className="explanation-section">
      <strong>Window context</strong>
      <dl className="evidence-grid compact-evidence-grid">
        {rows.map(([label, value]) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd>{String(value)}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

function FindingDetail({ finding }: { finding: ZeekFinding }) {
  return (
    <div className="detail-stack">
      <div className="detail-head">
        <FindingBadge severity={finding.severity} />
        <strong>{finding.name}</strong>
      </div>
      <dl className="evidence-grid">
        <div>
          <dt>Source</dt>
          <dd>{finding.source}</dd>
        </div>
        <div>
          <dt>Notice</dt>
          <dd>{finding.notice ? "raised" : "not raised"}</dd>
        </div>
        <div>
          <dt>Timestamp</dt>
          <dd>{formatZeekTimestamp(finding.timestamp)}</dd>
        </div>
        <div>
          <dt>UID</dt>
          <dd>{finding.uid ?? "none"}</dd>
        </div>
      </dl>
      <div>
        <SourcedHeading source="Zeek">Zeek Record</SourcedHeading>
        <pre className="evidence-json" aria-label="Zeek finding record JSON">{JSON.stringify(finding.record, null, 2)}</pre>
      </div>
    </div>
  );
}

function ScanDetail({ job }: { job: JobDetail }) {
  const detail = job.analysis_detail;
  const logCounts = countZeekRecords(detail.zeek_records);
  const zeekFindings = job.zeek_findings;
  const isStreaming = job.input_kind === "live_zeek" && job.status === "running";
  return (
    <div className="detail-stack">
      <div className="detail-head">
        <StatusIcon status={job.status} />
        <strong>{job.display_name || job.input_location || job.id}</strong>
        {isStreaming ? (
          <span className="live-stream-badge" role="status">
            <Activity size={14} aria-hidden="true" />
            Streaming live
          </span>
        ) : null}
      </div>
      {isStreaming ? (
        <p className="live-stream-copy">
          Zeek records, model features, findings, and alerts update while this capture is running.
        </p>
      ) : null}
      <dl className="evidence-grid">
        <div>
          <dt>Status</dt>
          <dd>{job.status}</dd>
        </div>
        <div>
          <dt>Input</dt>
          <dd>{job.input_kind ?? "pcap"}</dd>
        </div>
        <div>
          <dt>Records</dt>
          <dd>{job.total_records}</dd>
        </div>
        <div>
          <dt>Flows</dt>
          <dd>{job.total_flows}</dd>
        </div>
        <div>
          <dt>Alerts</dt>
          <dd>{job.alerts.length}</dd>
        </div>
        <div>
          <dt>Zeek Logs</dt>
          <dd>{detail.zeek_logs.length}</dd>
        </div>
        <div>
          <dt>Zeek Findings</dt>
          <dd>{zeekFindings.length}</dd>
        </div>
      </dl>
      {job.error ? (
        <div>
          <h3>Job Error</h3>
          <pre className="evidence-json danger-block" aria-label="Job error detail">{job.error}</pre>
        </div>
      ) : null}
      {zeekFindings.length ? (
        <div className="finding-block">
          <SourcedHeading source="Zeek">Zeek Findings</SourcedHeading>
          <ul className="finding-list">
            {zeekFindings.map((record, index) => (
              <li key={record.id || `${String(record.timestamp ?? "unknown")}-${record.name}-${index}`}>
                <strong>{record.name}</strong>
                <span>
                  {record.source}
                  {" · "}
                  {formatZeekTimestamp(record.timestamp)}
                  {" · "}
                  notice {record.notice ? "raised" : "not raised"}
                </span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      <div>
        <SourcedHeading source="ML model">Stored Alerts</SourcedHeading>
        <pre className="evidence-json" aria-label="Stored alerts JSON">{JSON.stringify(job.alerts, null, 2)}</pre>
      </div>
      <div>
        <SourcedHeading source="Zeek">Zeek Record Counts</SourcedHeading>
        <pre className="evidence-json" aria-label="Zeek record counts JSON">{JSON.stringify(logCounts, null, 2)}</pre>
      </div>
      <div>
        <SourcedHeading source="Zeek">Raw Zeek Records</SourcedHeading>
        <pre className="evidence-json" aria-label="Raw Zeek records JSON">{JSON.stringify(detail.zeek_records, null, 2)}</pre>
      </div>
      <div>
        <SourcedHeading source="Zeek">Flow Features</SourcedHeading>
        <pre className="evidence-json" aria-label="Flow features JSON">{JSON.stringify(detail.flow_features, null, 2)}</pre>
      </div>
      <div>
        <SourcedHeading source="ML model">Host Window Features</SourcedHeading>
        <pre className="evidence-json" aria-label="Host window features JSON">{JSON.stringify(detail.host_window_features, null, 2)}</pre>
      </div>
    </div>
  );
}

function EmptyState({ text }: { text: string }) {
  return <div className="empty-state">{text}</div>;
}

function buildSummary(
  metrics: MetricsSummary | undefined,
  pcapCount: number,
  alertCount: number,
  findingCount: number,
  liveMonitors: LiveMonitorSession[],
  jobs: AnalysisJob[],
) {
  return {
    pcaps: metrics?.pcaps ?? pcapCount,
    alerts: metrics?.alerts ?? alertCount,
    zeekFindings: metrics?.zeek_findings ?? findingCount,
    critical: metrics?.critical_alerts ?? 0,
    activeJobs: metrics?.active_jobs ?? jobs.filter((job) => job.status === "queued" || job.status === "running").length,
    activeMonitors:
      metrics?.active_monitors ?? liveMonitors.filter((monitor) => monitor.status === "running" || monitor.status === "stopping").length,
  };
}

function buildSecurityEvents(alerts: AlertRecord[], findings: ZeekFinding[]): SecurityEvent[] {
  return [
    ...alerts.map((alert) => ({ kind: "alert" as const, id: alert.id, created_at: alert.created_at, alert })),
    ...findings.map((finding) => ({ kind: "finding" as const, id: finding.id, created_at: finding.created_at, finding })),
  ].sort((first, second) => Date.parse(second.created_at) - Date.parse(first.created_at));
}

function countBySeverity(alerts: AlertRecord[]): Record<Severity, number> {
  return alerts.reduce(
    (counts, alert) => {
      counts[alert.severity] += 1;
      return counts;
    },
    { low: 0, medium: 0, high: 0, critical: 0 } satisfies Record<Severity, number>,
  );
}

function countZeekRecords(records: JobDetail["analysis_detail"]["zeek_records"]) {
  return records.reduce<Record<string, number>>((counts, record) => {
    counts[record.log_type] = (counts[record.log_type] ?? 0) + 1;
    return counts;
  }, {});
}

function hasActiveJobs(jobs: AnalysisJob[] | undefined) {
  return jobs?.some((job) => job.status === "queued" || job.status === "running") ?? false;
}

function prependJob(queryClient: QueryClient, job: AnalysisJob) {
  queryClient.setQueryData<AnalysisJob[]>(["jobs"], (current = []) => [
    job,
    ...current.filter((existing) => existing.id !== job.id),
  ]);
}

function modelModeLabel(status: ModelStatus) {
  if (!status.healthy) return "Unavailable";
  if (status.mode === "trained_isolation_forest") return "Trained IF";
  if (status.mode === "rule_baseline") return "Rule baseline";
  if (status.mode === "fallback") return "Fallback";
  return status.mode;
}

function modelDetail(status: ModelStatus) {
  if (status.error) return status.error;
  if (status.mode === "trained_isolation_forest") {
    const rows = status.training?.training_rows;
    const runCount = Array.isArray(status.training?.training_runs) ? status.training.training_runs.length : 0;
    return `${status.window_seconds ?? 60}s source-host windows · ${String(rows ?? "unknown")} training rows · ${runCount} training runs`;
  }
  if (status.mode === "rule_baseline") {
    return `${status.rule_count ?? 0} deterministic rules · set ANOMALY_MODEL_PATH to use a trained artifact`;
  }
  return status.configured_path;
}

function formatZeekTimestamp(value: unknown) {
  if (typeof value !== "number" || !Number.isFinite(value)) return "unknown time";
  return formatDate(new Date(value * 1000).toISOString());
}

function summarizeJobError(error: string) {
  if (error.includes("zeek") || error.includes("Zeek")) {
    return "Zeek could not parse this capture. Verify the PCAP is valid and rerun analysis.";
  }
  if (error.length > 140) {
    return `${error.slice(0, 137)}...`;
  }
  return error;
}

function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : "unknown error";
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

function clampDuration(value: string) {
  const parsed = Number.parseInt(value, 10);
  if (Number.isNaN(parsed)) return 1;
  return Math.min(3600, Math.max(1, parsed));
}

function initialTheme(): Theme {
  if (typeof window === "undefined") return "light";
  const saved = readTheme();
  if (saved === "light" || saved === "dark") return saved;
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function readTheme(): Theme | null {
  try {
    const saved = window.localStorage?.getItem("app-theme");
    return saved === "light" || saved === "dark" ? saved : null;
  } catch {
    return null;
  }
}

function saveTheme(theme: Theme) {
  try {
    window.localStorage?.setItem("app-theme", theme);
  } catch {
    // Some embedded/test browsers disable storage; the DOM theme still applies.
  }
}

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <Dashboard />
    </QueryClientProvider>
  );
}
