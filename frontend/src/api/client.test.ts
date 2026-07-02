import { afterEach, describe, expect, test, vi } from "vitest";
import { listPcaps, startAnalysis } from "./client";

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
});
