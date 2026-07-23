import { afterEach, describe, expect, test, vi } from "vitest";
import { getJobDetail, getModelStatus, listPcaps, startAnalysis } from "./client";

describe("API client", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  test("returns parsed JSON for successful requests", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(JSON.stringify([{ id: "pcap-1" }]), { status: 200 })),
    );

    await expect(listPcaps()).resolves.toEqual([{ id: "pcap-1" }]);
  });

  test("raises API detail on failed requests", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(JSON.stringify({ detail: "not found" }), { status: 404 })),
    );

    await expect(startAnalysis("missing")).rejects.toThrow("not found");
  });

  test("loads job detail from the detail endpoint", async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ id: "job-1", analysis_detail: { zeek_records: [] } }), { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);

    await expect(getJobDetail("job-1")).resolves.toEqual({ id: "job-1", analysis_detail: { zeek_records: [] } });
    expect(fetchMock).toHaveBeenCalledWith("/analysis/jobs/job-1/detail", undefined);
  });

  test("loads active model status", async () => {
    const payload = { mode: "rule_baseline", healthy: true };
    const fetchMock = vi.fn(async () => new Response(JSON.stringify(payload), { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);

    await expect(getModelStatus()).resolves.toEqual(payload);
    expect(fetchMock).toHaveBeenCalledWith("/model/status", undefined);
  });
});
