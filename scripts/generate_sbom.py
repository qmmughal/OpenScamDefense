"""Generate CycloneDX 1.5 SBOM and SHA-256 checksums for OpenScamDefense artifacts."""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata as importlib_metadata
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65_536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def collect_python_components() -> List[Dict[str, Any]]:
    components: List[Dict[str, Any]] = []
    seen = set()
    for dist in sorted(importlib_metadata.distributions(), key=lambda d: (d.metadata.get("Name") or "").lower()):
        name = (dist.metadata.get("Name") or "").strip()
        version = (dist.version or "0.0.0").strip()
        if not name or (name.lower(), version) in seen:
            continue
        seen.add((name.lower(), version))
        license_expr = (dist.metadata.get("License-Expression") or dist.metadata.get("License") or "").strip()
        comp: Dict[str, Any] = {
            "type": "library",
            "name": name,
            "version": version,
            "purl": f"pkg:pypi/{name.lower()}@{version}",
        }
        if license_expr and len(license_expr) <= 120:
            comp["licenses"] = [{"license": {"name": license_expr}}]
        components.append(comp)
    return components


def collect_npm_components() -> List[Dict[str, Any]]:
    components: List[Dict[str, Any]] = []
    lock_path = ROOT / "web" / "package-lock.json"
    if lock_path.exists():
        data = json.loads(lock_path.read_text(encoding="utf-8"))
        for pkg_path, meta in sorted(data.get("packages", {}).items()):
            if not pkg_path or not isinstance(meta, dict):
                continue
            name = pkg_path.split("node_modules/")[-1]
            version = str(meta.get("version") or "0.0.0")
            comp: Dict[str, Any] = {
                "type": "library",
                "name": name,
                "version": version,
                "purl": f"pkg:npm/{name}@{version}",
            }
            lic = meta.get("license")
            if isinstance(lic, str) and lic:
                comp["licenses"] = [{"license": {"id": lic}}]
            components.append(comp)

    sdk_pkg = ROOT / "sdk" / "typescript" / "package.json"
    if sdk_pkg.exists():
        sdk_meta = json.loads(sdk_pkg.read_text(encoding="utf-8"))
        components.append(
            {
                "type": "library",
                "name": sdk_meta["name"],
                "version": sdk_meta["version"],
                "purl": f"pkg:npm/{sdk_meta['name'].replace('@', '%40')}@{sdk_meta['version']}",
                "licenses": [{"license": {"id": sdk_meta.get("license", "Apache-2.0")}}],
            }
        )
    return components


def collect_model_components() -> List[Dict[str, Any]]:
    components: List[Dict[str, Any]] = []
    artifacts_dir = ROOT / "models" / "artifacts"
    if not artifacts_dir.exists():
        return components
    for onnx_path in sorted(artifacts_dir.glob("*.onnx")):
        components.append(
            {
                "type": "machine-learning-model",
                "name": onnx_path.name,
                "version": "1.0.0",
                "hashes": [{"alg": "SHA-256", "content": _sha256_file(onnx_path)}],
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            }
        )
    return components


def generate_sbom(output_path: Path) -> Dict[str, Any]:
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:openscamdefense-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "component": {
                "type": "application",
                "name": "OpenScamDefense",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            },
        },
        "components": collect_python_components() + collect_npm_components() + collect_model_components(),
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(bom, indent=2), encoding="utf-8")
    return bom


def write_checksums(artifact_dirs: List[Path], output_path: Path) -> List[str]:
    lines: List[str] = []
    for d in artifact_dirs:
        if not d.exists():
            continue
        for p in sorted(d.rglob("*")):
            if p.is_file() and p.name != output_path.name:
                digest = _sha256_file(p)
                rel = p.relative_to(ROOT).as_posix() if p.is_relative_to(ROOT) else p.name
                lines.append(f"{digest}  {rel}")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return lines


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate CycloneDX 1.5 SBOM and artifact SHA-256 checksums.")
    parser.add_argument("--output", type=Path, default=ROOT / "release" / "sbom.cdx.json")
    parser.add_argument("--checksums-dir", type=Path, default=None)
    parser.add_argument("--checksums-out", type=Path, default=ROOT / "release" / "SHA256SUMS.txt")
    args = parser.parse_args()

    bom = generate_sbom(args.output)
    print(f"Generated CycloneDX 1.5 SBOM with {len(bom['components'])} components at {args.output}")
    if args.checksums_dir is not None:
        lines = write_checksums([args.checksums_dir], args.checksums_out)
        print(f"Wrote {len(lines)} SHA-256 checksums to {args.checksums_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
