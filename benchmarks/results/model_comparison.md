# OpenScamBench Provider & Calibration Comparison

| Dataset | Provider | Accuracy | Precision | Recall | F1 | FPR | ECE (10-bin) | Brier Score | Mean Latency (ms) | P95 Latency (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| v1 (64 samples) | `RuleOnlyProvider` | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.1424 | 0.0485 | 0.26 | 0.555 |
| v1 (64 samples) | `LocalStatisticalProvider` | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.1321 | 0.0378 | 0.201 | 0.478 |
| v1 (64 samples) | `ONNXProvider (FP32)` | 0.9844 | 0.9778 | 1.0000 | 0.9888 | 0.0500 | 0.1489 | 0.0409 | 5.131 | 0.843 |
| v1 (64 samples) | `ONNXProvider (INT8)` | 0.9844 | 0.9778 | 1.0000 | 0.9888 | 0.0500 | 0.1489 | 0.0409 | 1.009 | 0.892 |
| v2 (40 samples) | `RuleOnlyProvider` | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.1504 | 0.0479 | 11.739 | 16.476 |
| v2 (40 samples) | `LocalStatisticalProvider` | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.1526 | 0.0431 | 1.406 | 10.985 |
| v2 (40 samples) | `ONNXProvider (FP32)` | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.1720 | 0.0471 | 1.782 | 16.16 |
| v2 (40 samples) | `ONNXProvider (INT8)` | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.1719 | 0.0471 | 1.598 | 11.169 |
