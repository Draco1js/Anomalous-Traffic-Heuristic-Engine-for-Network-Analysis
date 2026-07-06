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
  await page.route("**/metrics/summary", async (route) => {
    await route.fulfill({ json: { pcaps: 2, jobs: 2, active_jobs: 0, failed_jobs: 1, alerts: 0, critical_alerts: 0 } });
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
});

test("dashboard stays responsive and avoids raw command overflow", async ({ page }) => {
  await page.goto("/");

  await expect(page.getByRole("heading", { name: "CLOVE" })).toBeVisible();
  await expect(page.getByText("Zeek could not parse this capture")).toBeVisible();
  await expect(page.getByText("/usr/local/zeek")).toHaveCount(0);

  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(1);

  const workspaceColumns = await page.locator(".workspace").evaluate((element) => getComputedStyle(element).gridTemplateColumns);
  if (page.viewportSize() && page.viewportSize()!.width <= 1180) {
    expect(workspaceColumns.split(" ").length).toBe(1);
  }
});
