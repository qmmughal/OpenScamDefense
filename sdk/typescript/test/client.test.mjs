import test from "node:test";
import assert from "node:assert/strict";
import {
  analyzeBrowserTextQuick,
  OpenScamDefenseClient,
  OpenScamDefenseError,
} from "../dist/index.js";

test("OpenScamDefenseClient sends auth/version headers and parses analyzeText, batch, and guard", async () => {
  const seenHeaders = [];
  const seenPaths = [];
  const mockFetch = async (url, init) => {
    seenPaths.push(new URL(String(url)).pathname);
    seenHeaders.push(init?.headers ?? {});
    const pathname = new URL(String(url)).pathname;
    if (pathname.startsWith("/api/v1/guard/tools/")) {
      return new Response(
        JSON.stringify({
          tool: "check_payment_request",
          decision: "require_approval",
          allowed_to_proceed: false,
          requires_human_approval: true,
          risk_category: "low",
          risk_score: 0,
          sensitive_data_detected: false,
          reasons: ["Mandatory human verification"],
          recommended_actions: ["Verify independently"],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }
    return new Response(
      JSON.stringify({
        analysis_id: "osd_test_1",
        input_type: "text",
        risk_category: "high",
        risk_score: 76.0,
        score_interpretation: "Uncalibrated",
        uncertainty: { level: "low", reasons: [] },
        scam_categories: ["financial_fraud"],
        indicators: [],
        supporting_evidence: [],
        detector_versions: {},
        recommended_actions: [],
        limitations: [],
        analyzed_at: "2026-12-16T00:00:00Z",
        processing_time_ms: 0.4,
        summary: "HIGH risk",
      }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  };

  const client = new OpenScamDefenseClient({
    baseUrl: "http://127.0.0.1:8000/",
    apiKey: "test-api-key",
    clientVersion: "0.9.0",
    fetchImpl: mockFetch,
  });

  const batch = await client.analyzeBatch([
    { text: "Buy Apple gift card" },
    { url: "https://paypa1-verify.xyz" },
  ]);
  assert.equal(batch.length, 2);
  assert.deepEqual(seenPaths, ["/api/v1/analyze/text", "/api/v1/analyze/url"]);
  assert.equal(seenHeaders[0]["X-OSD-API-Key"], "test-api-key");
  assert.equal(seenHeaders[0]["X-OSD-Client-Version"], "0.9.0");

  const guard = await client.callGuardTool("check_payment_request", {
    instruction_text: "Pay invoice #12",
  });
  assert.equal(guard.requires_human_approval, true);
  assert.equal(guard.allowed_to_proceed, false);

  const quick = analyzeBrowserTextQuick("Send Apple gift card and seed phrase");
  assert.equal(quick.riskCategory, "moderate");
});

test("OpenScamDefenseClient throws OpenScamDefenseError on HTTP 422", async () => {
  const mockFetch = async () =>
    new Response(JSON.stringify({ detail: "Invalid input" }), { status: 422 });
  const client = new OpenScamDefenseClient({ fetchImpl: mockFetch });
  await assert.rejects(() => client.analyzeUrl("bad"), OpenScamDefenseError);
});
