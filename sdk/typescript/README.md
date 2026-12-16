# `@qmmughal/openscamdefense-sdk`

Zero-dependency TypeScript/JavaScript SDK using standard `fetch` (Node 18+ and modern browsers).

```ts
import { OpenScamDefenseClient } from "@qmmughal/openscamdefense-sdk";

const client = new OpenScamDefenseClient({ baseUrl: "http://127.0.0.1:8000" });
const result = await client.analyzeText("URGENT: Buy Apple gift cards now.");
console.log(result.risk_category, result.risk_score);
```
