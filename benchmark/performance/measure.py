"""Time, memory and file counts of a scan, on a project built the same way every time.

    python -m benchmark.performance.measure [--units 40] [--repeat 5] [--out FILE]

The project is made of copies of ``tests/fixtures`` and of generated modules
without AI, which is what most files of a repository are.  ``--target DIR``
measures a directory of your own instead; it is only read.  Every run is a new
process, and a run with a cache must find what a run without one finds.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ("xfile-py-candidate", "xfile-ts-candidate", "vulnerable-ai-app", "locked-ai-app")
PYTHON = '''

def total_{n}(rows: list[dict[str, int]], limit: int = {n}) -> int:
    """Add up the rows below the limit."""
    result = 0
    for row in rows:
        if row.get("amount", 0) < limit:
            result += row["amount"]
    return result
'''
TYPESCRIPT = """
export function label{n}(items: string[], limit = {n}): string {{
  const shown = items.slice(0, limit).map((item) => item.trim());
  return shown.length > 0 ? shown.join(", ") : "none";
}}
"""


def build(root: Path, units: int) -> None:
    """A project with four small AI apps and four ordinary modules per unit."""
    for unit in range(units):
        base = root / f"unit{unit:03}"
        for name in FIXTURES:
            shutil.copytree(ROOT / "tests" / "fixtures" / name, base / name)
        # Packages of the same name in every unit would be ambiguous, and then no
        # import between two files is followed.
        python = base / "xfile-py-candidate"
        for package in ("assistant", "prompts", "routes", "tools"):
            (python / package).rename(python / f"{package}_{unit}")
        for path in python.rglob("*.py"):
            text = re.sub(r"(?m)^from (assistant|prompts|routes|tools)\.", rf"from \1_{unit}.",
                          path.read_text("utf-8"))
            path.write_text(text, "utf-8")
        plain = base / "plain"
        plain.mkdir()
        for part in range(3):
            body = "".join(PYTHON.format(n=n) for n in range(25))
            (plain / f"sums_{unit}_{part}.py").write_text(f'"""Sums."""\n{body}', "utf-8")
        body = "".join(TYPESCRIPT.format(n=n) for n in range(25))
        (plain / f"labels_{unit}.ts").write_text(body, "utf-8")


def digest(root: Path) -> str:
    """Says whether two measurements used the same files."""
    found = hashlib.sha256()
    for path in sorted(item for item in root.rglob("*") if item.is_file()):
        found.update(path.relative_to(root).as_posix().encode() + b"\0" + path.read_bytes())
    return found.hexdigest()


def meaning(result: Any) -> str:
    """A digest of a scan result without its time, run id and use of the cache."""
    document = {
        "inventory": result.inventory.model_dump(mode="json"),
        "findings": [finding.model_dump(mode="json") for finding in result.findings],
        "score": result.score.model_dump(mode="json"),
    }
    document["inventory"]["metadata"].pop("created_at", None)
    document["inventory"]["metadata"].pop("run_id", None)
    for name in ("duration_ms", "cache"):
        document["inventory"]["stats"].pop(name, None)
    return hashlib.sha256(json.dumps(document, sort_keys=True).encode()).hexdigest()


def one_run(target: Path, cache_dir: Path | None) -> dict[str, Any]:
    """Scan in this process, which was started for it."""
    from aibom.service import run_scan

    stages: list[tuple[str, float]] = []
    options: dict[str, Any] = {}
    started = time.perf_counter()
    if cache_dir is not None:
        from aibom.cache import ScanCache

        options["cache"] = ScanCache(cache_dir, targets=[target])
    result = run_scan(
        target, progress=lambda name: stages.append((name, time.perf_counter())), **options
    )
    ended = time.perf_counter()
    stages.append(("end", ended))
    stats = result.inventory.stats
    use = getattr(stats, "cache", None)
    return {
        "seconds": ended - started,
        "stages": {
            name: after - before
            for (name, before), (_, after) in zip(stages, stages[1:], strict=False)
        },
        "peak_mb": _peak_mb(),
        "files": stats.files_scanned,
        "bytes": stats.bytes_scanned,
        "entities": len(result.inventory.entities),
        "not_analyzed": len(stats.unparsed_files) + len(stats.skipped_files),
        "reused": use.files_reused if use is not None else 0,
        "meaning": meaning(result),
    }


def _peak_mb() -> float | None:
    """The largest resident size of this process; not available on Windows."""
    try:
        import resource
    except ImportError:
        return None
    size = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return float(size / (1024 * 1024 if sys.platform == "darwin" else 1024))


def _spawn(target: Path, cache_dir: Path | None) -> dict[str, Any]:
    command = [sys.executable, "-m", "benchmark.performance.measure", "--run", str(target)]
    if cache_dir is not None:
        command += ["--cache-dir", str(cache_dir)]
    done = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=True)
    found: dict[str, Any] = json.loads(done.stdout.splitlines()[-1])
    return found


def _summary(runs: list[dict[str, Any]]) -> dict[str, Any]:
    peaks = [run["peak_mb"] for run in runs if run["peak_mb"] is not None]
    last = runs[-1]
    return {
        "seconds": round(statistics.median(run["seconds"] for run in runs), 3),
        "seconds_range": [round(pick(run["seconds"] for run in runs), 3) for pick in (min, max)],
        "stages": {
            name: round(statistics.median(run["stages"][name] for run in runs), 3)
            for name in last["stages"]
        },
        "peak_mb": round(statistics.median(peaks), 1) if peaks else None,
        "files": last["files"],
        "reused": last["reused"],
    }


def measure(target: Path, repeat: int, *, editable: bool, cached: bool) -> dict[str, Any]:
    full = [_spawn(target, None) for _ in range(repeat)]
    report: dict[str, Any] = {
        "conditions": {
            "python": platform.python_version(),
            "system": f"{platform.system()} {platform.machine()}",
            "cpus": os.cpu_count(),
            "repeat": repeat,
            "project_digest": digest(target) if editable else None,
            "files": full[0]["files"],
            "bytes": full[0]["bytes"],
            "entities": full[0]["entities"],
            "files_not_analyzed": full[0]["not_analyzed"],
        },
        "runs": {"without a cache": _summary(full)},
        "same_result": {},
    }
    if not cached:
        return report
    with tempfile.TemporaryDirectory() as folder:
        cold = [_spawn(target, Path(folder) / str(number)) for number in range(repeat)]
        store = Path(folder) / "0"
        warm = [_spawn(target, store) for _ in range(repeat)]
        cases = {"empty cache": (cold, full[0]), "nothing changed": (warm, full[0])}
        if editable:
            for name, file in (
                ("one file changed, imported by none", "unit000/plain/sums_0_0.py"),
                (
                    "one file changed, in a group of 4",
                    "unit000/xfile-py-candidate/prompts_0/builder.py",
                ),
            ):
                path = target / file
                runs = []
                for number in range(repeat):
                    text = path.read_text("utf-8")
                    path.write_text(f"{text}\nVALUE_{number} = {number}\n", "utf-8")
                    runs.append(_spawn(target, store))
                cases[name] = (runs, _spawn(target, None))
        for name, (runs, expected) in cases.items():
            report["runs"][name] = _summary(runs)
            report["same_result"][name] = runs[-1]["meaning"] == expected["meaning"]
        report["cache_bytes"] = sum(item.stat().st_size for item in store.iterdir())
    return report


def to_markdown(report: dict[str, Any]) -> str:
    conditions = report["conditions"]
    lines = [
        "# Scan performance",
        "",
        f"{conditions['files']} files, {conditions['bytes'] / 1e6:.1f} MB, "
        f"{conditions['entities']} components, {conditions['files_not_analyzed']} file(s) not "
        f"analyzed. Python {conditions['python']}, {conditions['system']}, "
        f"{conditions['cpus']} CPUs; median of {conditions['repeat']} processes.",
        "",
        "| Run | Seconds | Range | Peak memory (MB) | Files reused | Same result as a full scan |",
        "|---|---:|---:|---:|---:|---|",
    ]
    for name, run in report["runs"].items():
        same = report["same_result"].get(name)
        low, high = run["seconds_range"]
        peak = "N/A" if run["peak_mb"] is None else f"{run['peak_mb']:.0f}"
        lines.append(
            f"| {name} | {run['seconds']:.2f} | {low:.2f}-{high:.2f} | {peak} "
            f"| {run['reused']}/{run['files']} "
            f"| {'-' if same is None else 'yes' if same else 'NO'} |"
        )
    if "cache_bytes" in report:
        lines += ["", f"Size of the cache after all runs: {report['cache_bytes'] / 1e6:.1f} MB."]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--units", type=int, default=40)
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument("--target", type=Path)
    parser.add_argument("--no-cache", action="store_true", help="measure the full scan only")
    parser.add_argument("--out", type=Path, help="write FILE.json and FILE.md")
    parser.add_argument("--run", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--cache-dir", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.run is not None:
        print(json.dumps(one_run(args.run, args.cache_dir)))
        return 0
    cached = not args.no_cache
    if args.target is not None:
        report = measure(args.target.resolve(), args.repeat, editable=False, cached=cached)
    else:
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "project"
            build(target, args.units)
            report = measure(target, args.repeat, editable=True, cached=cached)
            report["conditions"]["units"] = args.units
    text = to_markdown(report)
    print(text)
    if args.out is not None:
        args.out.with_suffix(".json").write_text(json.dumps(report, indent=2) + "\n", "utf-8")
        args.out.with_suffix(".md").write_text(text, "utf-8")
    return 0 if all(report["same_result"].values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
