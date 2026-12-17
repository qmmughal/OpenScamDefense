"""Train a compact CPU-friendly PyTorch MLP on synthetic_train_v1 and export FP32 + INT8 ONNX."""

from __future__ import annotations

import json
from pathlib import Path

import torch
import torch.nn as nn
from onnxruntime.quantization import QuantType, quantize_dynamic

from openscamdefense.providers.registry import compute_sha256
from openscamdefense.providers.text_featurizer import FEATURE_DIM, vectorize_batch

ROOT = Path(__file__).resolve().parent.parent
TRAIN_PATH = ROOT / "models" / "synthetic_train_v1.jsonl"
ARTIFACT_DIR = ROOT / "models" / "artifacts"
ONNX_PATH = ARTIFACT_DIR / "osd_text_mlp_v1.onnx"
SHA_PATH = ARTIFACT_DIR / "osd_text_mlp_v1.sha256"
INT8_ONNX_PATH = ARTIFACT_DIR / "osd_text_mlp_v1_int8.onnx"
INT8_SHA_PATH = ARTIFACT_DIR / "osd_text_mlp_v1_int8.sha256"


class TextScamMLP(nn.Module):
    def __init__(self, input_dim: int = FEATURE_DIM) -> None:
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(input_dim, 64),
            nn.ReLU(),
            nn.Dropout(0.1),
            nn.Linear(64, 1),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.net(x)


def train_and_export() -> tuple[str, str]:
    torch.manual_seed(42)
    rows = [
        json.loads(line)
        for line in TRAIN_PATH.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    texts = [str(r["text"]) for r in rows]
    labels = [float(r["label"]) for r in rows]

    x_np = vectorize_batch(texts)
    x_tensor = torch.from_numpy(x_np)
    y_tensor = torch.tensor(labels, dtype=torch.float32).unsqueeze(1)

    model = TextScamMLP(input_dim=FEATURE_DIM)
    optimizer = torch.optim.Adam(model.parameters(), lr=1e-2, weight_decay=1e-4)
    criterion = nn.BCEWithLogitsLoss()

    model.train()
    for _ in range(140):
        optimizer.zero_grad()
        logits = model(x_tensor)
        loss = criterion(logits, y_tensor)
        loss.backward()
        optimizer.step()

    model.eval()
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    dummy_input = torch.zeros((1, FEATURE_DIM), dtype=torch.float32)

    torch.onnx.export(
        model,
        dummy_input,
        str(ONNX_PATH),
        input_names=["features"],
        output_names=["logits"],
        dynamic_axes={"features": {0: "batch"}, "logits": {0: "batch"}},
        opset_version=17,
        dynamo=False,
    )

    sha_fp32 = compute_sha256(ONNX_PATH)
    SHA_PATH.write_text(f"{sha_fp32}\n", encoding="utf-8")

    # Dynamic INT8 quantization for smaller CPU distribution footprint
    quantize_dynamic(
        model_input=str(ONNX_PATH),
        model_output=str(INT8_ONNX_PATH),
        weight_type=QuantType.QUInt8,
    )
    sha_int8 = compute_sha256(INT8_ONNX_PATH)
    INT8_SHA_PATH.write_text(f"{sha_int8}\n", encoding="utf-8")

    print(
        f"Exported FP32 {ONNX_PATH.name} ({ONNX_PATH.stat().st_size} B, sha256={sha_fp32[:12]}...) "
        f"and INT8 {INT8_ONNX_PATH.name} ({INT8_ONNX_PATH.stat().st_size} B, sha256={sha_int8[:12]}...)"
    )
    return sha_fp32, sha_int8


if __name__ == "__main__":
    train_and_export()
