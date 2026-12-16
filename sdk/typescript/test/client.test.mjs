import test from "node:test";
import assert from "node:assert/strict";
import { OpenScamDefenseClient, OpenScamDefenseError } from "../dist/index.js";

test("OpenScamDefenseClient sends analyzeText request and parses result", async () => {
  let capturedUrl = "";
  let capturedBody = "";
  const mockFetch = async (url, init) => {
    capturedUrl = String(url);
    capturedBody = String(init?.body ?? "");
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
    fetchImpl: mockFetch,
  });
  const res = await client.analyzeText("Buy Apple gift card");
  assert.equal(capturedUrl, "http://127.0.0.1:8000/api/v1/analyze/text");
  assert.match(capturedBody, /"save_to_history":false/);
  assert.equal(res.risk_category, "high");
  assert.equal(res.risk_score, 76.0);
});

test("OpenScamDefenseClient throws OpenScamDefenseError on HTTP 422", async () => {
  const mockFetch = async () =>
    new Response(JSON.stringify({ detail: "Invalid input" }), { status: 422 });
  const client = new OpenScamDefenseClient({ fetchImpl: mockFetch });
  await assert.rejects(() => client.analyzeUrl("bad"), OpenScamDefenseError);
});
