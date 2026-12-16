# OpenScamDefense Python SDK (`openscamdefense-sdk`)

Integrate OpenScamDefense into Python services via HTTP (`OpenScamDefenseClient` / `AsyncOpenScamDefenseClient`) or embedded offline mode (`LocalOpenScamDefenseClient`).

```python
from openscamdefense_sdk import OpenScamDefenseClient

with OpenScamDefenseClient("http://127.0.0.1:8000") as client:
    result = client.analyze_text("URGENT: Your account is locked. Buy Apple gift cards.")
    print(result["risk_category"], result["risk_score"])
```
