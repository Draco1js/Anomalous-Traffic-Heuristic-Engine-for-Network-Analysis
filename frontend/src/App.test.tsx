import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { App } from "./App";

const pcaps = [
  {
    id: "pcap-1",
    filename: "traffic.pcap",
    path: "data/uploads/traffic.pcap",
    created_at: "2026-07-02T06:00:00Z",
  },
];

const alerts = [
  {
    id: "alert-1",
    job_id: "job-1",
    flow_id: "C1",
    severity: "critical",
    score: 0.92,
    flow: {
      flow_id: "C1",
      timestamp: 0,
      source_ip: "10.0.0.5",
      destination_ip: "203.0.113.10",
      source_port: 12345,
      destination_port: 443,
      protocol: "tcp",
      service: "unknown",
      connection_state: "REJ",
      duration: 800,
      origin_bytes: 2000000,
      response_bytes: 10,
      total_bytes: 2000010,
      outbound_inbound_ratio: 200000,
      missed_bytes: 5,
      origin_packets: 10,
      response_packets: 1,
      total_packets: 11,
      dns_query_count: 0,
      http_event_count: 0,
      weird_event_count: 3,
    },
    anomaly: {
      flow_id: "C1",
      score: 0.92,
      threshold: 0.65,
      is_anomaly: true,
      severity: "critical",
      reasons: ["3 Zeek weird event(s)"],
    },
    explanation: {
      provider: "local",
      model: "template",
      text: "Critical alert explanation",
      used_fallback: true,
      category: "possible TCP port scan",
      evidence: ["593 failed connections covered 591 destination ports."],
      benign_alternatives: ["Authorized vulnerability scanning can produce the same pattern."],
      limitations: ["The anomaly score is not a malicious probability."],
      recommended_actions: ["Confirm whether the source is an authorized scanner."],
      context_summary: {
        connection_count: 593,
        connections_per_second: 200,
        failed_connection_count: 593,
        dominant_destination_ip: "203.0.113.10",
        dominant_destination_port: 443,
        sources_targeting_dominant_endpoint: 1,
      },
      failure_reason: "OPENROUTER_API_KEY is not configured",
    },
    created_at: "2026-07-02T06:01:00Z",
  },
];

const jobs = [
  {
    id: "job-1",
    pcap_id: "pcap-1",
    status: "completed",
    error: null,
    total_records: 12,
    total_flows: 3,
    created_at: "2026-07-02T06:02:00Z",
    updated_at: "2026-07-02T06:03:00Z",
  },
];

const zeekFindings = [
  {
    id: "finding-1",
    job_id: "job-1",
    log_type: "weird",
    name: "ip_hdr_len_zero",
    source: "IP",
    timestamp: 1622130530.134967,
    uid: null,
    notice: false,
    severity: "informational",
    record: {
      log_type: "weird",
      fields: {
        ts: 1622130530.134967,
        name: "ip_hdr_len_zero",
        source: "IP",
        notice: false,
      },
    },
    created_at: "2026-07-02T06:03:00Z",
  },
];

const liveMonitors = [
  {
    id: "monitor-1",
    interface: "eth0",
    segment_seconds: 5,
    max_segments: null,
    status: "running",
    error: null,
    jobs_started: 2,
    created_at: "2026-07-02T06:03:00Z",
    updated_at: "2026-07-02T06:04:00Z",
    stopped_at: null,
  },
];

const failedJobs = [
  ...jobs,
  {
    id: "job-2",
    pcap_id: "pcap-1",
    status: "failed",
    error: "Command '['/usr/local/zeek/bin/zeek', '-r', 'data/uploads/bad.pcap', 'LogAscii::use_json=T']' returned non-zero exit status 1.",
    total_records: 0,
    total_flows: 0,
    created_at: "2026-07-02T06:04:00Z",
    updated_at: "2026-07-02T06:05:00Z",
  },
];

const jobDetail = {
  ...jobs[0],
  input_kind: "pcap",
  input_location: "data/uploads/traffic.pcap",
  display_name: "traffic.pcap",
  input_metadata: {},
  alerts,
  zeek_findings: zeekFindings,
  analysis_detail: {
    input: {
      kind: "pcap",
      location: "data/uploads/traffic.pcap",
      display_name: "traffic.pcap",
      metadata: {},
    },
    zeek_logs: ["data/zeek_logs/traffic/conn.log", "data/zeek_logs/traffic/dns.log"],
    zeek_records: [
      {
        log_type: "conn",
        fields: {
          uid: "C1",
          ts: 0,
          "id.orig_h": "10.0.0.5",
          "id.resp_h": "203.0.113.10",
        },
      },
      {
        log_type: "dns",
        fields: {
          uid: "C1",
          query: "example.test",
        },
      },
      {
        log_type: "weird",
        fields: {
          ts: 0.5,
          name: "ip_hdr_len_zero",
          source: "IP",
          notice: false,
        },
      },
    ],
    zeek_findings: zeekFindings,
    flow_features: [alerts[0].flow],
    host_window_features: [
      {
        run_id: "traffic.pcap",
        window_start: 0,
        window_end: 60,
        source_ip: "10.0.0.5",
        connection_count: 3,
        unique_destination_port_count: 3,
      },
    ],
    alert_count: 1,
    finding_count: 1,
  },
};

const metrics = {
  pcaps: 1,
  jobs: 1,
  active_jobs: 0,
  failed_jobs: 0,
  alerts: 1,
  critical_alerts: 1,
  zeek_findings: 1,
  live_monitors: 1,
  active_monitors: 1,
};

const modelStatus = {
  configured_path: "ml/models/baseline_rules.json",
  source: "default",
  exists: true,
  healthy: true,
  model_type: "json_rule_baseline",
  model_version: "0.1.0",
  observation_type: "flow",
  mode: "rule_baseline",
  threshold: 0.65,
  rule_count: 7,
  selected_features: [],
  training: null,
  error: null,
};

describe("App", () => {
  beforeEach(() => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url === "/pcaps?limit=50") return jsonResponse(pcaps);
        if (url === "/alerts?limit=50") return jsonResponse(alerts);
        if (url === "/zeek-findings?limit=50") return jsonResponse(zeekFindings);
        if (url === "/analysis/live-zeek/monitors?limit=50") return jsonResponse(liveMonitors);
        if (url === "/analysis/jobs?limit=50") return jsonResponse(failedJobs);
        if (url === "/metrics/summary") return jsonResponse(metrics);
        if (url === "/model/status") return jsonResponse(modelStatus);
        if (url === "/analysis/live-zeek/interfaces") return jsonResponse({ interfaces: ["eth0", "lo"] });
        if (url === "/alerts/alert-1") return jsonResponse(alerts[0]);
        if (url === "/analysis/jobs/job-1/detail") return jsonResponse(jobDetail);
        if (url === "/analysis/jobs/job-2/detail") {
          return jsonResponse({
            ...failedJobs[1],
            input_kind: "pcap",
            input_location: "data/uploads/bad.pcap",
            display_name: "bad.pcap",
            input_metadata: {},
            alerts: [],
            zeek_findings: [],
            analysis_detail: {
              input: null,
              zeek_logs: [],
              zeek_records: [],
              zeek_findings: [],
              flow_features: [],
              host_window_features: [],
              alert_count: 0,
              finding_count: 0,
            },
          });
        }
        if (url === "/pcaps/upload") return jsonResponse(pcaps[0]);
        if (url === "/analysis/live-zeek/start") {
          return jsonResponse({
            id: "job-live",
            pcap_id: null,
            input_kind: "live_zeek",
            input_location: "eth0",
            display_name: "live:eth0",
            input_metadata: { interface: "eth0", duration_seconds: 5 },
            status: "queued",
            error: null,
            total_records: 0,
            total_flows: 0,
            created_at: "2026-07-07T00:00:00Z",
            updated_at: "2026-07-07T00:00:00Z",
          });
        }
        if (url === "/analysis/live-zeek/monitors/start") {
          return jsonResponse({
            id: "monitor-2",
            interface: "eth0",
            segment_seconds: 5,
            max_segments: null,
            status: "running",
            error: null,
            jobs_started: 0,
            created_at: "2026-07-07T00:00:00Z",
            updated_at: "2026-07-07T00:00:00Z",
            stopped_at: null,
          });
        }
        if (url === "/analysis/live-zeek/monitors/monitor-1/stop") {
          return jsonResponse({ ...liveMonitors[0], status: "stopping" });
        }
        if (url === "/analysis/pcap-1/start") {
          return jsonResponse({
            id: "job-1",
            pcap_id: "pcap-1",
            status: "queued",
            error: null,
            total_records: 0,
            total_flows: 0,
            created_at: "2026-07-02T06:02:00Z",
            updated_at: "2026-07-02T06:02:00Z",
          });
        }
        return jsonResponse({}, 404);
      }),
    );
  });

  afterEach(() => {
    window.localStorage?.clear();
    document.documentElement.removeAttribute("data-theme");
    vi.unstubAllGlobals();
  });

  test("renders dashboard data from the API", async () => {
    render(<App />);

    expect(await screen.findByText("A.T.H.E.N.A.")).toBeInTheDocument();
    expect((await screen.findAllByText("traffic.pcap")).length).toBeGreaterThan(0);
    expect(await screen.findByText("10.0.0.5 -> 203.0.113.10")).toBeInTheDocument();
    expect(screen.getByText("ML Critical")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Security Events" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Recent PCAPs" })).not.toBeInTheDocument();
    expect(screen.getAllByText("ip_hdr_len_zero").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("eth0 · every 5s · 2 jobs")).toBeInTheDocument();
    expect(screen.getByText("Rule baseline")).toBeInTheDocument();
    expect(screen.getByText("7 deterministic rules · set ANOMALY_MODEL_PATH to use a trained artifact")).toBeInTheDocument();
    expect(screen.getAllByText("ML model").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Zeek").length).toBeGreaterThan(0);
    const jobList = screen.getByText("3 flows / 12 records").closest(".job-item");
    expect(jobList).not.toBeNull();
    expect(within(jobList as HTMLElement).getByText("completed")).toBeInTheDocument();
    expect(screen.getByText("Zeek could not parse this capture. Verify the PCAP is valid and rerun analysis.")).toBeInTheDocument();
    expect(screen.queryByText((content) => content.includes("/usr/local/zeek"))).not.toBeInTheDocument();
  });

  test("shows alert detail when an alert is selected", async () => {
    render(<App />);

    fireEvent.click(await screen.findByText("10.0.0.5 -> 203.0.113.10"));

    expect(await screen.findByText("Critical alert explanation")).toBeInTheDocument();
    expect(screen.getByText("LLM")).toBeInTheDocument();
    expect(screen.getByText("3 Zeek weird event(s)")).toBeInTheDocument();
    expect(screen.getByText("possible TCP port scan")).toBeInTheDocument();
    expect(screen.getByText("Grounded evidence")).toBeInTheDocument();
    expect(screen.getByText("Benign alternatives")).toBeInTheDocument();
    expect(screen.getByText("Limitations")).toBeInTheDocument();
    expect(screen.getByText("Window context")).toBeInTheDocument();
    expect(screen.getAllByText(/OPENROUTER_API_KEY is not configured/).length).toBeGreaterThan(0);
    expect(screen.getByText(/Anomaly score 0.9200/)).toBeInTheDocument();
    expect(within(screen.getByLabelText("Alert flow evidence JSON")).getByText(/"source_ip": "10.0.0.5"/)).toBeInTheDocument();
  });

  test("shows Zeek finding detail when a finding is selected", async () => {
    render(<App />);

    const findingRow = await screen.findByRole("button", { name: /ip_hdr_len_zero/ });
    fireEvent.click(findingRow);

    expect(await screen.findByLabelText("Zeek finding record JSON")).toHaveTextContent('"name": "ip_hdr_len_zero"');
    expect(screen.getByText("Notice")).toBeInTheDocument();
    expect(screen.getByText("not raised")).toBeInTheDocument();
  });

  test("shows scan detail with raw Zeek records and generated features", async () => {
    render(<App />);

    expect(await screen.findByText("Raw Zeek Records")).toBeInTheDocument();
    expect(within(screen.getByLabelText("Raw Zeek records JSON")).getByText(/"log_type": "conn"/)).toBeInTheDocument();
    expect(screen.getByText("Flow Features")).toBeInTheDocument();
    expect(within(screen.getByLabelText("Flow features JSON")).getByText(/"flow_id": "C1"/)).toBeInTheDocument();
    expect(screen.getByText("Host Window Features")).toBeInTheDocument();
    expect(within(screen.getByLabelText("Host window features JSON")).getByText(/"unique_destination_port_count": 3/)).toBeInTheDocument();
    expect(screen.getAllByText("ip_hdr_len_zero").length).toBeGreaterThanOrEqual(2);
    expect(screen.getAllByText(/notice not raised/).length).toBeGreaterThanOrEqual(1);
    const analysisWorkspace = screen.getByLabelText("Analysis jobs and selected scan detail");
    expect(within(analysisWorkspace).getByRole("heading", { name: "Analysis Jobs" })).toBeInTheDocument();
    expect(within(analysisWorkspace).getByRole("heading", { name: "Selected Scan Detail" })).toBeInTheDocument();
    expect(
      within(analysisWorkspace).getByRole("heading", { name: "Analysis Jobs" })
        .compareDocumentPosition(within(analysisWorkspace).getByRole("heading", { name: "Selected Scan Detail" }))
      & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
  });

  test("labels partial live job results as streaming", async () => {
    const fetchMock = vi.mocked(fetch);
    const defaultImplementation = fetchMock.getMockImplementation();
    const liveJob = {
      ...jobs[0],
      id: "job-live",
      pcap_id: null,
      input_kind: "live_zeek",
      input_location: "en0",
      display_name: "live:en0",
      input_metadata: { interface: "en0", duration_seconds: 60 },
      status: "running",
      total_records: 7,
      total_flows: 3,
    };
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === "/analysis/jobs?limit=50") return jsonResponse([liveJob]);
      if (url === "/analysis/jobs/job-live/detail") {
        return jsonResponse({
          ...liveJob,
          alerts: [],
          zeek_findings: [],
          analysis_detail: {
            ...jobDetail.analysis_detail,
            alert_count: 0,
            finding_count: 0,
            is_partial: true,
          },
        });
      }
      if (!defaultImplementation) return jsonResponse({}, 404);
      return defaultImplementation(input, init);
    });

    render(<App />);

    expect(await screen.findByText("Streaming live")).toBeInTheDocument();
    expect(screen.getByText(/update while this capture is running/)).toBeInTheDocument();
    expect(screen.getByText("3 flows / 7 records")).toBeInTheDocument();
  });

  test("keeps selected security event detail paired with the event list", async () => {
    render(<App />);

    const securityWorkspace = await screen.findByLabelText("Security events and selected event detail");
    expect(within(securityWorkspace).getByRole("heading", { name: "Security Events" })).toBeInTheDocument();
    expect(within(securityWorkspace).getByRole("heading", { name: "Selected Event Detail" })).toBeInTheDocument();
    expect(within(securityWorkspace).getByRole("button", { current: true })).toBeInTheDocument();
  });

  test("refresh dashboard refetches the dashboard and selected detail queries", async () => {
    const fetchMock = vi.mocked(fetch);
    render(<App />);

    await screen.findByText("Raw Zeek Records");
    fetchMock.mockClear();

    fireEvent.click(screen.getByLabelText("Refresh dashboard"));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith("/pcaps?limit=50", undefined);
      expect(fetchMock).toHaveBeenCalledWith("/analysis/jobs?limit=50", undefined);
      expect(fetchMock).toHaveBeenCalledWith("/alerts?limit=50", undefined);
      expect(fetchMock).toHaveBeenCalledWith("/zeek-findings?limit=50", undefined);
      expect(fetchMock).toHaveBeenCalledWith("/analysis/live-zeek/monitors?limit=50", undefined);
      expect(fetchMock).toHaveBeenCalledWith("/metrics/summary", undefined);
      expect(fetchMock).toHaveBeenCalledWith("/model/status", undefined);
      expect(fetchMock).toHaveBeenCalledWith("/analysis/jobs/job-1/detail", undefined);
    });
  });

  test("rejects unsupported upload extensions before calling the API", async () => {
    render(<App />);
    const input = screen.getByTestId("pcap-input");
    const file = new File(["text"], "notes.txt", { type: "text/plain" });

    fireEvent.change(input, { target: { files: [file] } });

    expect(await screen.findByText("Only .pcap and .pcapng files are supported")).toBeInTheDocument();
  });

  test("starts a bounded live capture job", async () => {
    const fetchMock = vi.mocked(fetch);
    render(<App />);

    fireEvent.change(await screen.findByDisplayValue("eth0"), { target: { value: "eth0" } });
    fireEvent.change(screen.getByDisplayValue("60"), { target: { value: "5" } });
    fireEvent.click(screen.getByRole("button", { name: "Start live Zeek capture" }));

    expect(await screen.findByText("Live capture job queued")).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      "/analysis/live-zeek/start",
      expect.objectContaining({
        method: "POST",
        body: JSON.stringify({ interface: "eth0", duration_seconds: 5 }),
      }),
    );
  });

  test("starts and stops a continuous live monitor", async () => {
    const fetchMock = vi.mocked(fetch);
    render(<App />);

    fireEvent.change(await screen.findByDisplayValue("eth0"), { target: { value: "eth0" } });
    fireEvent.change(screen.getByDisplayValue("60"), { target: { value: "5" } });
    fireEvent.click(screen.getByRole("button", { name: "Start continuous live Zeek monitor" }));

    expect(await screen.findByText("Live monitor running")).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      "/analysis/live-zeek/monitors/start",
      expect.objectContaining({
        method: "POST",
        body: JSON.stringify({ interface: "eth0", segment_seconds: 5 }),
      }),
    );

    fireEvent.click(screen.getByLabelText("Stop live monitor on eth0"));

    expect(await screen.findByText("Live monitor stopping")).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      "/analysis/live-zeek/monitors/monitor-1/stop",
      expect.objectContaining({ method: "POST" }),
    );
  });

  test("toggles dark mode explicitly", async () => {
    render(<App />);

    fireEvent.click(await screen.findByLabelText("Switch to dark mode"));

    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(screen.getByLabelText("Switch to light mode")).toBeInTheDocument();
  });
});

function jsonResponse(payload: unknown, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}
