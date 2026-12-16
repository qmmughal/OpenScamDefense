# Plugin Development Guide (`docs/PLUGIN_DEVELOPMENT.md`)

OpenScamDefense supports modular detectors through the `BaseDetector` interface (`detectors/base.py`).

## 1. Implementing a Custom Detector

Subclass `BaseDetector` and implement `analyze(context: AnalysisContext) -> DetectorResult`:

```python
from openscamdefense.core.models import (
    DetectorResult,
    EvidenceItem,
    Indicator,
    InputType,
    ScamCategory,
    Severity,
)
from openscamdefense.detectors.base import AnalysisContext, BaseDetector


class CustomInvoiceDetector(BaseDetector):
    name = "custom_invoice_detector"
    version = "0.1.0"
    supported_inputs = {InputType.TEXT, InputType.COMBINED}

    def analyze(self, context: AnalysisContext) -> DetectorResult:
        text = context.normalized_text
        indicators: list[Indicator] = []
        evidence: list[EvidenceItem] = []

        if "wire transfer updated" in text.lower():
            indicators.append(
                Indicator(
                    id="invoice_wire_change",
                    detector=self.name,
                    category=ScamCategory.FINANCIAL_FRAUD,
                    severity=Severity.HIGH,
                    weight=0.55,
                    title="Sudden wire transfer instruction change",
                    explanation=(
                        "Requests to switch payment to a new wire account are a common "
                        "business email compromise (BEC) tactic."
                    ),
                    recommended_action="Verify the bank change by calling a known, trusted phone number.",
                )
            )
            evidence.append(
                EvidenceItem(
                    detector=self.name,
                    indicator_id="invoice_wire_change",
                    snippet="wire transfer updated",
                    description="Matched sudden wire-transfer modification phrasing.",
                )
            )

        return DetectorResult(
            detector_name=self.name,
            detector_version=self.version,
            indicators=indicators,
            evidence=evidence,
        )
```

## 2. Registering Your Detector in the Pipeline

```python
from openscamdefense.core.pipeline import DetectionPipeline
from openscamdefense.detectors.text_scam import TextScamDetector
from openscamdefense.detectors.url_analyzer import OfflineURLDetector

pipeline = DetectionPipeline(
    detectors=[TextScamDetector(), OfflineURLDetector(), CustomInvoiceDetector()]
)
```

## 3. Detector Design Rules

1. **Zero Outbound Network Calls by Default:** Never automatically visit, crawl, or resolve untrusted URLs inside a detector.
2. **Bounded Execution:** Never apply unbounded backtracking regexes to untrusted input; rely on `context.normalized_text` (already length-checked).
3. **Plain-Language Explanations:** Write `title`, `explanation`, and `recommended_action` for ordinary non-technical users.
4. **Honest Metadata:** Return accurate `detector_version` and report partial failures via `DetectorResult.warnings`.
