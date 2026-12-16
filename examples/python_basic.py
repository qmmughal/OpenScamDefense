"""Basic Python usage example for OpenScamDefense."""

from openscamdefense.core.models import AnalysisRequest
from openscamdefense.core.pipeline import DetectionPipeline


def main() -> None:
    pipeline = DetectionPipeline()

    text_result = pipeline.analyze_text(
        "URGENT: Your bank account has been suspended. Verify your login credentials at https://secure-bank-check.xyz/login"
    )
    print("Text Analysis:", text_result.risk_category.value, text_result.risk_score)
    print("Summary:", text_result.summary)
    for ind in text_result.indicators:
        print(f" - [{ind.severity.value}] {ind.title}: {ind.explanation}")

    url_result = pipeline.analyze_url("https://paypa1-security-verify.xyz/signin")
    print("\nURL Analysis:", url_result.risk_category.value, url_result.risk_score)
    print("Uncertainty:", url_result.uncertainty.level.value, url_result.uncertainty.reasons)

    combined = pipeline.analyze(
        AnalysisRequest(
            text="Your one-time security code is 482910. Never share this code with anyone.",
            url="https://www.paypal.com/signin",
        )
    )
    print("\nLegitimate Example:", combined.risk_category.value, combined.risk_score)


if __name__ == "__main__":
    main()
