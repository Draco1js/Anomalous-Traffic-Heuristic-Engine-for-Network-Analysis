import { expect, test } from "@playwright/test";

const longName = "c5a76be1c6774a11a6ec0096bdd7900e_dns_query.pcap";

test.beforeEach(async ({ page }) => {
  await page.route("**/pcaps?limit=50", async (route) => {
    await route.fulfill({
      json: [
        { id: "pcap-1", filename: longName, path: "data/uploads/one.pcap", created_at: "2026-07-02T07:14:00Z" },
        { id: "pcap-2", filename: "dummy.pcap", path: "data/uploads/dummy.pcap", created_at: "2026-07-02T06:23:00Z" },
      ],
    });
  });
  await page.route("**/alerts?limit=50", async (route) => route.fulfill({ json: [] }));
  await page.route("**/zeek-findings?limit=50", async (route) => route.fulfill({ json: [] }));
  await page.route("**/analysis/live-zeek/monitors?limit=50", async (route) => route.fulfill({ json: [] }));
  await page.route("**/analysis/live-zeek/interfaces", async (route) => route.fulfill({ json: { interfaces: ["eth0", "lo"] } }));
  await page.route("**/model/status", async (route) => {
    await route.fulfill({
      json: {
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
      },
    });
  });
  await page.route("**/metrics/summary", async (route) => {
    await route.fulfill({
      json: {
        pcaps: 2,
        jobs: 2,
        active_jobs: 0,
        failed_jobs: 1,
        alerts: 0,
        critical_alerts: 0,
        zeek_findings: 0,
        live_monitors: 0,
        active_monitors: 0,
      },
    });
  });
  await page.route("**/analysis/jobs?limit=50", async (route) => {
    await route.fulfill({
      json: [
        {
          id: "job-1",
          pcap_id: "pcap-1",
          status: "completed",
          error: null,
          total_records: 2,
          total_flows: 1,
          created_at: "2026-07-02T07:15:00Z",
          updated_at: "2026-07-02T07:15:00Z",
        },
        {
          id: "job-2",
          pcap_id: "pcap-2",
          status: "failed",
          error: "Command '['/usr/local/zeek/bin/zeek', '-r', 'data/uploads/dummy.pcap', 'LogAscii::use_json=T']' returned non-zero exit status 1.",
          total_records: 0,
          total_flows: 0,
          created_at: "2026-07-02T06:23:00Z",
          updated_at: "2026-07-02T06:24:00Z",
        },
      ],
    });
  });
  await page.route("**/analysis/jobs/job-1/detail", async (route) => {
    await route.fulfill({
      json: {
        id: "job-1",
        pcap_id: "pcap-1",
        input_kind: "pcap",
        input_location: "data/uploads/one.pcap",
        display_name: longName,
        input_metadata: {},
        status: "completed",
        error: null,
        total_records: 2,
        total_flows: 1,
        created_at: "2026-07-02T07:15:00Z",
        updated_at: "2026-07-02T07:15:00Z",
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
      },
    });
  });
});

test("dashboard stays responsive and avoids raw command overflow", async ({ page }) => {
  await page.goto("/");

  await expect(page.getByRole("heading", { name: "A.T.H.E.N.A." })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Detection Model" })).toBeVisible();
  await expect(page.getByText("Rule baseline")).toBeVisible();
  await expect(page.getByText("Zeek could not parse this capture")).toBeVisible();
  await expect(page.getByText("/usr/local/zeek")).toHaveCount(0);

  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(1);

  const workspaceColumns = await page.locator(".linked-panels").first().evaluate((element) => getComputedStyle(element).gridTemplateColumns);
  if (page.viewportSize() && page.viewportSize()!.width <= 1180) {
    expect(workspaceColumns.split(" ").length).toBe(1);
  }
});

test("dark mode keeps readable colors and responsive layout", async ({ page }) => {
  await page.goto("/");

  await page.getByLabel("Switch to dark mode").click();

  const theme = await page.evaluate(() => document.documentElement.dataset.theme);
  expect(theme).toBe("dark");

  const colorState = await page.evaluate(() => {
    const bodyStyle = getComputedStyle(document.body);
    const panel = document.querySelector(".panel");
    const panelStyle = panel ? getComputedStyle(panel) : null;
    return {
      bodyBackground: bodyStyle.backgroundColor,
      bodyColor: bodyStyle.color,
      panelBackground: panelStyle?.backgroundColor ?? "",
      panelColor: panelStyle?.color ?? "",
      scrollDelta: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    };
  });

  expect(colorState.bodyBackground).not.toBe(colorState.bodyColor);
  expect(colorState.panelBackground).not.toBe(colorState.panelColor);
  expect(colorState.scrollDelta).toBeLessThanOrEqual(1);
  await expect(page.getByLabel("Switch to light mode")).toBeVisible();
});
