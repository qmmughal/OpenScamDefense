"""Build the OpenScamDefense wheel and smoke-test installing/running it in a clean environment."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
import venv
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description="Smoke-test built OpenScamDefense wheel outside repo root.")
    parser.add_argument("--offline", action="store_true", help="Install --no-deps and verify against clean site extraction.")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        dist_dir = tmp_path / "dist"
        dist_dir.mkdir(parents=True, exist_ok=True)

        subprocess.run(
            [sys.executable, "-m", "build", "--no-isolation", "--wheel", "--outdir", str(dist_dir), str(ROOT)],
            check=True,
        )
        wheels = list(dist_dir.glob("openscamdefense-*.whl"))
        if not wheels:
            raise RuntimeError("No wheel produced.")
        wheel = wheels[0]

        with zipfile.ZipFile(wheel) as zf:
            names = set(zf.namelist())
        if not any(n.startswith("openscamdefense/rules/") and n.endswith(".json") for n in names):
            raise RuntimeError("Built wheel is missing openscamdefense/rules/*.json package data!")
        if not any(n.startswith("openscamdefense/benchmarks/datasets/") for n in names):
            raise RuntimeError("Built wheel is missing benchmarks/datasets package data!")

        env_dir = tmp_path / "clean-venv"
        venv.EnvBuilder(with_pip=True).create(env_dir)
        py_bin = env_dir / ("Scripts" if os.name == "nt" else "bin") / ("python.exe" if os.name == "nt" else "python")
        cli_bin = env_dir / ("Scripts" if os.name == "nt" else "bin") / ("openscamdefense.exe" if os.name == "nt" else "openscamdefense")

        pip_cmd = [str(py_bin), "-m", "pip", "install"]
        if args.offline:
            pip_cmd.extend(["--no-deps", "--no-index"])
        pip_cmd.append(str(wheel))
        subprocess.run(pip_cmd, check=True)

        env = os.environ.copy()
        if args.offline:
            # Make third-party deps (fastapi/pydantic/idna/etc.) visible without the repo editable .pth
            import site

            dep_paths = [p for p in site.getsitepackages() if Path(p).exists()]
            env["PYTHONPATH"] = os.pathsep.join(dep_paths)
            # Ensure openscamdefense itself loads from the clean venv's site-packages first
            venv_site = str(next((env_dir / "Lib").glob("site-packages")) if os.name == "nt" else next((env_dir / "lib").glob("python*/site-packages")))
            env["PYTHONPATH"] = os.pathsep.join([venv_site, *dep_paths])

        smoke_code = (
            "from pathlib import Path; "
            "from fastapi.testclient import TestClient; "
            "import openscamdefense; "
            "from openscamdefense.api.app import app; "
            "from openscamdefense.core.pipeline import DetectionPipeline; "
            "p = Path(openscamdefense.__file__).resolve(); "
            "print('Loaded from:', p); "
            "res = DetectionPipeline().analyze_url('https://paypa1-security-verify.xyz/signin'); "
            "assert res.risk_category.value in {'high', 'critical'}, res.risk_category; "
            "assert TestClient(app).get('/health').status_code == 200; "
            "print('Wheel smoke test OK:', res.risk_category.value, res.risk_score)"
        )
        subprocess.run([str(py_bin), "-c", smoke_code], cwd=str(tmp_path), env=env, check=True)
        if not args.offline and cli_bin.exists():
            subprocess.run([str(cli_bin), "--version"], cwd=str(tmp_path), env=env, check=True)

        print(f"Wheel smoke check passed for {wheel.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
