# OpenScamBench Provider Comparison

| Dataset | Provider | Accuracy | Precision | Recall | F1 | FPR | Mean Latency (ms) | P95 Latency (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| v1 (64 samples) | `RuleOnlyProvider` | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.23 | 0.466 |
| v1 (64 samples) | `LocalStatisticalProvider` | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.177 | 0.435 |
| v1 (64 samples) | `ONNXProvider` | 0.9844 | 0.9778 | 1.0000 | 0.9888 | 0.0500 | 5.308 | 0.723 |
| v2 (40 samples) | `RuleOnlyProvider` | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 2.106 | 14.228 |
| v2 (40 samples) | `LocalStatisticalProvider` | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 1.623 | 14.394 |
| v2 (40 samples) | `ONNXProvider` | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 1.91 | 14.382 |
