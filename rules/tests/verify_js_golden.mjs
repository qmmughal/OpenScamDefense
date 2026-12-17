import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { analyzeInput as analyzeExt } from "../../browser-extension/src/local_analyzer.js";
import { analyzeInput as analyzeSpace } from "../../huggingface/space-static/analyzer.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const fixtures = JSON.parse(
  fs.readFileSync(path.join(ROOT, "rules", "tests", "golden_fixtures.json"), "utf8")
);

let checked = 0;
for (const [label, fn] of [
  ["browser-extension", analyzeExt],
  ["space-static", analyzeSpace],
]) {
  for (const fx of fixtures) {
    const res = fn({ text: fx.text, url: fx.url });
    assert.ok(
      fx.expected_categories.includes(res.riskCategory),
      `[${label}] ${fx.id}: expected ${fx.expected_categories.join("/")} got ${res.riskCategory} (score=${res.riskScore})`
    );
    const ids = new Set(res.indicators.map((i) => i.id));
    for (const reqId of fx.required_indicator_ids) {
      assert.ok(
        ids.has(reqId),
        `[${label}] ${fx.id}: missing indicator '${reqId}' in ${JSON.stringify([...ids])}`
      );
    }
    checked += 1;
  }
}

console.log(`JS cross-platform golden verification PASSED (${checked} engine/fixture assertions).`);
