"""Reproducible real-world URL benchmark against OpenPhish, PhishTank, and Tranco Top 1M.

Evaluates OpenScamDefense's strictly offline lexical URL detector on real public
phishing feeds paired with top-ranked legitimate domains so users and security
researchers can inspect honest recall, false-positive rate (FPR), PR-AUC, latency,
and failure modes instead of relying only on synthetic fixtures.

Safety notes:
- Downloaded feeds are cached outside git (``benchmarks/.cache/`` by default).
- Evaluation runs 100% offline: suspicious URLs are never visited or resolved.
- Generated Markdown reports never embed active clickable phishing URLs; they
  publish aggregate metrics, TLD/platform failure breakdowns, and benign top-domain
  false positives only.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import platform
import statistics
import sys
import time
import urllib.request
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

from openscamdefense import __version__
from openscamdefense.benchmarks.runner import compute_pr_auc
from openscamdefense.core.domain_parser import OfflinePublicSuffixList
from openscamdefense.core.models import AnalysisRequest, RiskCategory
from openscamdefense.core.pipeline import DetectionPipeline

OPENPHISH_URL = "https://openphish.com/feed.txt"
PHISHTANK_CSV_URL = "https://data.phishtank.com/data/online-valid.csv"
TRANCO_ZIP_URL = "https://tranco-list.eu/top-1m.csv.zip"

_USER_AGENT = f"OpenScamDefense-RealWorldBenchmark/{__version__} (+https://github.com/qmmughal/OpenScamDefense)"

# Legitimate shared hosting / PaaS / SaaS platforms frequently abused for phishing.
# Pure offline lexical rules cannot distinguish legitimate vs. malicious pages on these hosts
# without threat-intelligence feeds or active page inspection.
SHARED_HOSTING_PLATFORMS = (
    "pages.dev",
    "vercel.app",
    "workers.dev",
    "netlify.app",
    "web.app",
    "firebaseapp.com",
    "github.io",
    "gitlab.io",
    "azurewebsites.net",
    "herokuapp.com",
    "s3.amazonaws.com",
    "storage.googleapis.com",
    "blogspot.com",
    "weebly.com",
    "weeblysite.com",
    "wixsite.com",
    "square.site",
    "bolt.host",
    "gitbook.io",
    "framer.app",
    "framer.website",
    "webflow.io",
    "notion.site",
    "carrd.co",
    "r2.dev",
    "surge.sh",
    "duckdns.org",
    "trycloudflare.com",
    "ngrok-free.app",
    "sites.google.com",
    "docs.google.com",
    "forms.gle",
)


def _download_bytes(url: str, timeout: int = 30) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return resp.read()


def fetch_public_feeds(cache_dir: Path, timeout: int = 30) -> Dict[str, Path]:
    """Download OpenPhish, PhishTank, and Tranco Top 1M into a local cache directory."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    paths: Dict[str, Path] = {}

    op_path = cache_dir / "openphish.txt"
    op_path.write_bytes(_download_bytes(OPENPHISH_URL, timeout=timeout))
    paths["openphish"] = op_path

    pt_path = cache_dir / "phishtank.csv"
    pt_path.write_bytes(_download_bytes(PHISHTANK_CSV_URL, timeout=timeout))
    paths["phishtank"] = pt_path

    tranco_zip_bytes = _download_bytes(TRANCO_ZIP_URL, timeout=timeout)
    tranco_csv_path = cache_dir / "tranco_top_1m.csv"
    with zipfile.ZipFile(io.BytesIO(tranco_zip_bytes)) as zf:
        csv_name = next((n for n in zf.namelist() if n.endswith(".csv")), zf.namelist()[0])
        tranco_csv_path.write_bytes(zf.read(csv_name))
    paths["tranco"] = tranco_csv_path

    return paths


def load_openphish_urls(path: Path, limit: Optional[int] = None) -> List[str]:
    """Load deduplicated HTTP(S) URLs from an OpenPhish plain-text feed."""
    seen: set[str] = set()
    urls: List[str] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        url = raw.strip()
        if not url.startswith(("http://", "https://")) or url in seen:
            continue
        seen.add(url)
        urls.append(url)
        if limit is not None and len(urls) >= limit:
            break
    return urls


def load_phishtank_urls(path: Path, limit: Optional[int] = 2000) -> List[str]:
    """Load deduplicated verified HTTP(S) URLs from a PhishTank CSV export."""
    seen: set[str] = set()
    urls: List[str] = []
    with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            url = (row.get("url") or "").strip()
            if not url.startswith(("http://", "https://")) or url in seen:
                continue
            seen.add(url)
            urls.append(url)
            if limit is not None and len(urls) >= limit:
                break
    return urls


def load_tranco_urls(path: Path, limit: int = 2000) -> List[str]:
    """Load top-N legitimate domains from Tranco CSV as HTTPS URLs."""
    seen: set[str] = set()
    urls: List[str] = []
    with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        for row in csv.reader(handle):
            if not row:
                continue
            domain = row[-1].strip().lower()
            if not domain or "." not in domain or domain in seen:
                continue
            seen.add(domain)
            urls.append(f"https://{domain}/")
            if len(urls) >= limit:
                break
    return urls


def _percentile(sorted_values: Sequence[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    idx = min(len(sorted_values) - 1, max(0, int(round((pct / 100.0) * (len(sorted_values) - 1)))))
    return sorted_values[idx]


def _classify_shared_platform(host: str) -> Optional[str]:
    for platform_dom in SHARED_HOSTING_PLATFORMS:
        if host == platform_dom or host.endswith(f".{platform_dom}"):
            return platform_dom
    return None


def _evaluate_split(
    name: str,
    urls: Sequence[str],
    is_phishing: bool,
    pipeline: DetectionPipeline,
    psl: OfflinePublicSuffixList,
) -> Dict[str, Any]:
    latencies_ms: List[float] = []
    categories: Counter[str] = Counter()
    indicators: Counter[str] = Counter()
    missed_tlds: Counter[str] = Counter()
    missed_platforms: Counter[str] = Counter()
    benign_fps: List[Dict[str, Any]] = []
    scores: List[float] = []

    moderate_plus = 0
    high_plus = 0
    critical_count = 0
    shortener_only_fps = 0

    for url in urls:
        t0 = time.perf_counter()
        res = pipeline.analyze(AnalysisRequest(url=url))
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        scores.append(res.risk_score / 100.0)
        cat = res.risk_category.value
        categories[cat] += 1

        ind_ids = [ind.id for ind in res.indicators]
        for ind_id in ind_ids:
            indicators[ind_id] += 1

        is_mod = res.risk_category != RiskCategory.LOW
        is_high = res.risk_category in {RiskCategory.HIGH, RiskCategory.CRITICAL}
        if is_mod:
            moderate_plus += 1
        if is_high:
            high_plus += 1
        if res.risk_category == RiskCategory.CRITICAL:
            critical_count += 1

        if not is_phishing and is_mod:
            if ind_ids == ["url_shortener_hidden_destination"]:
                shortener_only_fps += 1
            else:
                host = (urlparse(url).hostname or url).lower()
                benign_fps.append(
                    {
                        "domain": host,
                        "risk_category": cat,
                        "risk_score": round(res.risk_score, 1),
                        "indicators": ind_ids,
                        "top_title": res.indicators[0].title if res.indicators else "",
                    }
                )
        elif is_phishing and not is_mod:
            host = (urlparse(url).hostname or "").lower()
            _, tld, _ = psl.extract_registrable(host)
            if tld:
                missed_tlds[tld] += 1
            shared = _classify_shared_platform(host)
            if shared:
                missed_platforms[shared] += 1

    total = len(urls)
    sorted_lat = sorted(latencies_ms)
    missed_total = total - moderate_plus if is_phishing else 0

    return {
        "name": name,
        "is_phishing": is_phishing,
        "total": total,
        "categories": dict(categories),
        "moderate_plus": moderate_plus,
        "moderate_plus_rate": round(moderate_plus / total, 4) if total else 0.0,
        "high_plus": high_plus,
        "high_plus_rate": round(high_plus / total, 4) if total else 0.0,
        "critical_count": critical_count,
        "shortener_only_fps": shortener_only_fps,
        "non_shortener_fp_rate": (
            round((moderate_plus - shortener_only_fps) / total, 4) if (total and not is_phishing) else 0.0
        ),
        "mean_latency_ms": round(statistics.mean(latencies_ms), 2) if latencies_ms else 0.0,
        "p95_latency_ms": round(_percentile(sorted_lat, 95.0), 2) if sorted_lat else 0.0,
        "top_indicators": indicators.most_common(10),
        "missed_total": missed_total,
        "missed_on_shared_hosting": sum(missed_platforms.values()),
        "missed_shared_platforms": missed_platforms.most_common(10),
        "missed_top_tlds": missed_tlds.most_common(10),
        "benign_fps": benign_fps,
        "_scores": scores,
    }


def _binary_metrics(
    y_true: Sequence[int],
    y_scores: Sequence[float],
    threshold: float,
) -> Dict[str, float]:
    tp = fp = tn = fn = 0
    for truth, score in zip(y_true, y_scores):
        pred = 1 if score >= threshold else 0
        if truth == 1 and pred == 1:
            tp += 1
        elif truth == 0 and pred == 1:
            fp += 1
        elif truth == 0 and pred == 0:
            tn += 1
        else:
            fn += 1
    total = tp + fp + tn + fn
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    acc = (tp + tn) / total if total else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
    }


def evaluate_real_world_urls(
    tranco_urls: Sequence[str],
    openphish_urls: Sequence[str],
    phishtank_urls: Sequence[str],
    pipeline: Optional[DetectionPipeline] = None,
) -> Dict[str, Any]:
    """Run strictly offline evaluation across Tranco benign + OpenPhish + PhishTank splits."""
    pipe = pipeline or DetectionPipeline()
    psl = OfflinePublicSuffixList.from_default()

    tranco_rep = _evaluate_split("Tranco Top Domains (Benign)", tranco_urls, False, pipe, psl)
    openphish_rep = _evaluate_split("OpenPhish (Active Phishing)", openphish_urls, True, pipe, psl)
    phishtank_rep = _evaluate_split("PhishTank (Recent Verified Phishing)", phishtank_urls, True, pipe, psl)

    # Deduplicated combined phishing set vs benign set for aggregate classification metrics
    seen_phish: set[str] = set()
    y_true: List[int] = []
    y_scores: List[float] = []

    for score in tranco_rep["_scores"]:
        y_true.append(0)
        y_scores.append(score)

    for split_urls, split_scores in (
        (openphish_urls, openphish_rep["_scores"]),
        (phishtank_urls, phishtank_rep["_scores"]),
    ):
        for url, score in zip(split_urls, split_scores):
            if url in seen_phish:
                continue
            seen_phish.add(url)
            y_true.append(1)
            y_scores.append(score)

    combined = {
        "total_samples": len(y_true),
        "benign_samples": len(tranco_urls),
        "unique_phishing_samples": len(seen_phish),
        "pr_auc": round(compute_pr_auc(y_true, y_scores), 4),
        "at_moderate_plus": _binary_metrics(y_true, y_scores, threshold=0.25),
        "at_high_plus": _binary_metrics(y_true, y_scores, threshold=0.55),
    }

    for rep in (tranco_rep, openphish_rep, phishtank_rep):
        rep.pop("_scores", None)

    return {
        "openscamdefense_version": __version__,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "python_version": sys.version.split()[0],
        "platform": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "configuration": "Strictly offline lexical rules only (DetectionPipeline(), zero threat-intel feeds, zero network requests during evaluation)",
        "splits": {
            "tranco": tranco_rep,
            "openphish": openphish_rep,
            "phishtank": phishtank_rep,
        },
        "combined": combined,
    }


def format_real_world_markdown(report: Dict[str, Any]) -> str:
    """Format a real-world benchmark report as honest, sanitized Markdown (no live phishing URLs)."""
    splits = report["splits"]
    tr = splits["tranco"]
    op = splits["openphish"]
    pt = splits["phishtank"]
    comb = report["combined"]
    mod = comb["at_moderate_plus"]
    high = comb["at_high_plus"]

    op_shared_pct = (
        100.0 * op["missed_on_shared_hosting"] / op["missed_total"] if op["missed_total"] else 0.0
    )
    pt_shared_pct = (
        100.0 * pt["missed_on_shared_hosting"] / pt["missed_total"] if pt["missed_total"] else 0.0
    )

    lines: List[str] = [
        "# Real-World Offline URL Benchmark (OpenPhish + PhishTank + Tranco)",
        "",
        f"- **OpenScamDefense Version**: `{report['openscamdefense_version']}`",
        f"- **Generated At (UTC)**: `{report['generated_at_utc']}`",
        f"- **Python / Platform**: `Python {report['python_version']}` on `{report['platform']}`",
        f"- **Configuration**: {report['configuration']}",
        f"- **Total Evaluated URLs**: `{comb['total_samples']:,}` (`{comb['benign_samples']:,}` Tranco top legitimate domains + `{comb['unique_phishing_samples']:,}` unique live phishing URLs)",
        "",
        "> [!NOTE]",
        "> Unlike `OpenScamBench v1–v4` (small synthetic regression fixtures), this benchmark tests **unseen, live public phishing feeds** against **top-ranked legitimate domains** with **zero threat-intel feeds loaded** and **zero outbound network requests**. Active phishing URLs are never written into this report.",
        "",
        "## Per-Dataset Results (Strictly Offline Lexical Rules)",
        "",
        "| Dataset | Role | Samples | Flagged `MODERATE+` | Flagged `HIGH+` | Mean Latency | P95 Latency |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: |",
        f"| **Tranco Top {tr['total']:,}** | Benign (lower is better) | {tr['total']:,} | {tr['moderate_plus']} ({tr['moderate_plus_rate']*100:.2f}% FPR; {tr['non_shortener_fp_rate']*100:.2f}% excl. URL shorteners) | {tr['high_plus']} ({tr['high_plus_rate']*100:.2f}% FPR) | {tr['mean_latency_ms']:.2f} ms | {tr['p95_latency_ms']:.2f} ms |",
        f"| **OpenPhish** | Active phishing (higher is better) | {op['total']:,} | {op['moderate_plus']} ({op['moderate_plus_rate']*100:.2f}% recall) | {op['high_plus']} ({op['high_plus_rate']*100:.2f}% recall) | {op['mean_latency_ms']:.2f} ms | {op['p95_latency_ms']:.2f} ms |",
        f"| **PhishTank** | Verified phishing (higher is better) | {pt['total']:,} | {pt['moderate_plus']} ({pt['moderate_plus_rate']*100:.2f}% recall) | {pt['high_plus']} ({pt['high_plus_rate']*100:.2f}% recall) | {pt['mean_latency_ms']:.2f} ms | {pt['p95_latency_ms']:.2f} ms |",
        "",
        "## Combined Classification Metrics",
        "",
        f"- **PR-AUC**: `{comb['pr_auc']:.4f}`",
        "",
        "| Operating Threshold | Precision | Recall | F1 | Benign FPR | TP | FP | TN | FN |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        f"| **`MODERATE+` (score >= 25)** | {mod['precision']:.4f} | {mod['recall']:.4f} | {mod['f1']:.4f} | {mod['fpr']:.4f} | {mod['tp']} | {mod['fp']} | {mod['tn']} | {mod['fn']} |",
        f"| **`HIGH+` (score >= 55)** | {high['precision']:.4f} | {high['recall']:.4f} | {high['f1']:.4f} | {high['fpr']:.4f} | {high['tp']} | {high['fp']} | {high['tn']} | {high['fn']} |",
        "",
        "## Why Offline Lexical Rules Miss ~60% of Live Phishing URLs",
        "",
        "Pure offline lexical URL inspection catches lookalike domains, homographs, typosquats, raw IPs, high-abuse TLDs, and randomized throwaway domains in under ~1–2 ms with zero network calls. However, it has an honest structural ceiling:",
        "",
        f"- **Abused PaaS / free-hosting platforms:** In this run, **{op['missed_on_shared_hosting']}/{op['missed_total']} ({op_shared_pct:.1f}%)** of missed OpenPhish URLs and **{pt['missed_on_shared_hosting']}/{pt['missed_total']} ({pt_shared_pct:.1f}%)** of missed PhishTank URLs were hosted on legitimate shared platforms (such as `pages.dev`, `vercel.app`, `weebly.com`, `blogspot.com`, `workers.dev`, `storage.googleapis.com`) with no brand impersonation in the hostname.",
        "- **Compromised or generic domains:** Many remaining misses are clean-looking `.com` / `.io` / `.cc` domains whose maliciousness lives in the webpage HTML/login form or sender context rather than the URL string alone.",
        "- **Takeaway:** A **LOW** URL-only score is never a guarantee of safety. In practice, OpenScamDefense is designed to pair offline URL heuristics with **message/email/screenshot context** (`analyze-text`, `analyze-email`, `analyze-image`) and **opt-in local threat-intelligence feeds** (`OpenScamIntel` offline OpenPhish/PhishTank/URLhaus ingestion).",
        "",
        "### Missed Phishing Breakdown (Aggregate Counts Only)",
        "",
        f"- **OpenPhish top missed shared hosts:** {', '.join(f'`{h}` ({c})' for h, c in op['missed_shared_platforms'][:6]) or 'none'}",
        f"- **OpenPhish top missed TLDs:** {', '.join(f'`.{t}` ({c})' for t, c in op['missed_top_tlds'][:6]) or 'none'}",
        f"- **PhishTank top missed shared hosts:** {', '.join(f'`{h}` ({c})' for h, c in pt['missed_shared_platforms'][:6]) or 'none'}",
        f"- **PhishTank top missed TLDs:** {', '.join(f'`.{t}` ({c})' for t, c in pt['missed_top_tlds'][:6]) or 'none'}",
        "",
        "## Benign False Positives on Tranco Top Domains",
        "",
        f"Out of `{tr['total']:,}` Tranco top domains, `{tr['shortener_only_fps']}` were intentional `MODERATE` warnings on public URL shorteners (`bit.ly`, `t.co`, `goo.gl`, `tinyurl.com`), and `{len(tr['benign_fps'])}` were non-shortener false positives:",
        "",
    ]

    if tr["benign_fps"]:
        lines.extend(
            [
                "| Domain | Risk Category | Score | Triggered Indicator(s) |",
                "| :--- | :--- | ---: | :--- |",
            ]
        )
        for fp in tr["benign_fps"][:25]:
            inds = ", ".join(f"`{i}`" for i in fp["indicators"])
            lines.append(f"| `{fp['domain']}` | `{fp['risk_category']}` | {fp['risk_score']:.1f} | {inds} |")
        if len(tr["benign_fps"]) > 25:
            lines.append(f"| *(+{len(tr['benign_fps']) - 25} more)* | | | |")
    else:
        lines.append("_No non-shortener false positives on this split._")

    lines.extend(
        [
            "",
            "## Reproduce Locally",
            "",
            "```bash",
            "# Downloads today's live OpenPhish, PhishTank, and Tranco Top 1M feeds into gitignored benchmarks/.cache/",
            "# and runs strictly offline URL evaluation (no suspicious URL is ever visited).",
            "python -m openscamdefense.benchmarks.real_world_url_eval \\",
            "  --fetch \\",
            "  --tranco-limit 2000 \\",
            "  --phishtank-limit 2000 \\",
            "  --output benchmarks/results/REAL_WORLD_URL_BENCHMARK.md",
            "```",
            "",
            "To run fully air-gapped with pre-downloaded local files:",
            "",
            "```bash",
            "python -m openscamdefense.benchmarks.real_world_url_eval \\",
            "  --openphish /path/to/openphish.txt \\",
            "  --phishtank /path/to/phishtank.csv \\",
            "  --tranco /path/to/top-1m.csv \\",
            "  --output benchmarks/results/REAL_WORLD_URL_BENCHMARK.md",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate OpenScamDefense offline URL detection against OpenPhish, PhishTank, and Tranco Top 1M."
    )
    parser.add_argument("--fetch", action="store_true", help="Download latest public feeds into --cache-dir.")
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=Path("benchmarks/.cache"),
        help="Gitignored cache directory for downloaded public feeds.",
    )
    parser.add_argument("--openphish", type=Path, default=None, help="Path to local OpenPhish plain-text feed.")
    parser.add_argument("--phishtank", type=Path, default=None, help="Path to local PhishTank CSV feed.")
    parser.add_argument("--tranco", type=Path, default=None, help="Path to local Tranco CSV (rank,domain).")
    parser.add_argument("--tranco-limit", type=int, default=2000, help="Number of top Tranco domains to test.")
    parser.add_argument("--phishtank-limit", type=int, default=2000, help="Max PhishTank URLs to test.")
    parser.add_argument("--openphish-limit", type=int, default=None, help="Optional cap on OpenPhish URLs.")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("benchmarks/results/REAL_WORLD_URL_BENCHMARK.md"),
        help="Output Markdown report path.",
    )
    parser.add_argument("--json-out", type=Path, default=None, help="Optional sanitized JSON summary output path.")
    args = parser.parse_args(argv)

    op_path = args.openphish
    pt_path = args.phishtank
    tr_path = args.tranco

    if args.fetch:
        fetched = fetch_public_feeds(args.cache_dir)
        op_path = op_path or fetched["openphish"]
        pt_path = pt_path or fetched["phishtank"]
        tr_path = tr_path or fetched["tranco"]
    else:
        op_path = op_path or (args.cache_dir / "openphish.txt")
        pt_path = pt_path or (args.cache_dir / "phishtank.csv")
        tr_path = tr_path or (args.cache_dir / "tranco_top_1m.csv")

    missing = [str(p) for p in (op_path, pt_path, tr_path) if not p.exists()]
    if missing:
        print(
            f"Missing feed files: {', '.join(missing)}. Pass --fetch or provide --openphish/--phishtank/--tranco.",
            file=sys.stderr,
        )
        return 2

    op_urls = load_openphish_urls(op_path, limit=args.openphish_limit)
    pt_urls = load_phishtank_urls(pt_path, limit=args.phishtank_limit)
    tr_urls = load_tranco_urls(tr_path, limit=args.tranco_limit)

    report = evaluate_real_world_urls(tr_urls, op_urls, pt_urls)
    markdown = format_real_world_markdown(report)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(markdown, encoding="utf-8")
    print(f"Wrote real-world URL benchmark report to {args.output}")

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"Wrote sanitized JSON summary to {args.json_out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
