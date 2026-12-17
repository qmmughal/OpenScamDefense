# OpenScamBench Provider & Calibration Comparison

| Dataset | Provider | Accuracy | Precision | Recall | F1 | FPR | ECE (10-bin) | Brier Score | Mean Latency (ms) | P95 Latency (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| v1 (64 samples) | `RuleOnlyProvider` | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.1392 | 0.0481 | 0.329 | 0.499 |
| v1 (64 samples) | `LocalStatisticalProvider` | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.1290 | 0.0375 | 0.179 | 0.447 |
| v1 (64 samples) | `ONNXProvider (FP32)` | 0.9844 | 0.9778 | 1.0000 | 0.9888 | 0.0500 | 0.1458 | 0.0406 | 5.516 | 0.722 |
| v1 (64 samples) | `ONNXProvider (INT8)` | 0.9844 | 0.9778 | 1.0000 | 0.9888 | 0.0500 | 0.1458 | 0.0406 | 0.705 | 0.781 |
| v2 (40 samples) | `RuleOnlyProvider` | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.1453 | 0.0474 | 6.758 | 34.64 |
| v2 (40 samples) | `LocalStatisticalProvider` | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.1477 | 0.0425 | 1.467 | 13.672 |
| v2 (40 samples) | `ONNXProvider (FP32)` | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.1670 | 0.0466 | 2.028 | 14.986 |
| v2 (40 samples) | `ONNXProvider (INT8)` | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.1669 | 0.0466 | 1.932 | 14.918 |
