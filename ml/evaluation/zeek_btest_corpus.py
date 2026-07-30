from __future__ import annotations

import argparse
import gzip
import json
import re
import shutil
import tempfile
from contextlib import contextmanager
from pathlib import Path

from backend.app.schemas.network import NetworkInput
from backend.app.services.findings import extract_zeek_findings
from backend.app.services.zeek import ZeekRunner, parse_zeek_logs
from ml.feature_engineering.features import build_flow_features, build_host_window_features
from ml.inference.behavioral import detect_behavioral_anomalies
from ml.inference.isolation_forest import IsolationForestAnomalyModel


CAPTURE_SUFFIXES = (".pcap", ".pcapng", ".pcap.gz", ".pcapng.gz")
EXPLICIT_ATTACK_PATTERN = re.compile(
    r"(?:"
    r"bruteforce|sshguess|scanner|nmap|flood|heartbleed|cve-\d+|smbghost|"
    r"smuggl|reverse-ssh|merlinc2|rst-inject|testmyids|vlan-sandwich|"
    r"excessive-pipelining|crafted|chunk_2pow64_overflow|"
    r"smtp-bdat-cmd-(?:chunk-size-overflow|negative-chunk-size)"
    r")",
    re.IGNORECASE,
)
ADVERSARIAL_PATTERN = re.compile(
    r"(?:"
    r"fuzz|oss-?fuzz|crash|overflow|bogus|corrupt|malformed|invalid|violation|"
    r"bad-(?:checksum|chksum|length|encoding|auth|status|backend|startup|list)|"
    r"truncat|too-large|too-long|unclosed|unknown-commands|protocol-error|"
    r"decrypt-fail|max-recursion|non-printable|missing-syn|no-handshake|"
    r"payload-syn|syn-bad|junk-before-request"
    r")",
    re.IGNORECASE,
)


def classify_capture(relative_path: str) -> str | None:
    if EXPLICIT_ATTACK_PATTERN.search(relative_path):
        return "explicit_attack"
    if ADVERSARIAL_PATTERN.search(relative_path):
        return "adversarial_security"
    return None


def discover_security_captures(traces_root: Path) -> list[tuple[Path, str, str]]:
    captures: list[tuple[Path, str, str]] = []
    for path in traces_root.rglob("*"):
        if not path.is_file() or not path.name.lower().endswith(CAPTURE_SUFFIXES):
            continue
        relative_path = path.relative_to(traces_root).as_posix()
        classification = classify_capture(relative_path)
        if classification:
            captures.append((path, relative_path, classification))
    return sorted(captures, key=lambda item: item[1])


def evaluate_corpus(
    traces_root: Path,
    model_path: Path,
    output_path: Path,
) -> dict:
    model = IsolationForestAnomalyModel.from_path(model_path)
    rows = []
    with tempfile.TemporaryDirectory(prefix="zeek-btest-eval-") as temporary_root:
        work_root = Path(temporary_root)
        for index, (capture, relative_path, classification) in enumerate(discover_security_captures(traces_root)):
            try:
                with readable_capture(capture, work_root / "captures" / str(index)) as readable:
                    logs = ZeekRunner(work_root / "logs" / str(index)).run(
                        NetworkInput(kind="pcap", location=readable, display_name=relative_path)
                    )
                    records = parse_zeek_logs(logs)
                    findings = extract_zeek_findings(records)
                    flows = build_flow_features(records)
                    windows = build_host_window_features(records, run_id=relative_path)
                    model_results = model.predict(windows)
                    behavioral_results = detect_behavioral_anomalies(flows, run_id=relative_path)
                rows.append(
                    {
                        "path": relative_path,
                        "classification": classification,
                        "status": "processed",
                        "zeek_logs": [path.name for path in logs],
                        "records": len(records),
                        "flows": len(flows),
                        "host_windows": len(windows),
                        "zeek_findings": len(findings),
                        "model_anomalies": sum(result.is_anomaly for result in model_results),
                        "behavioral_anomalies": len(behavioral_results),
                        "detected": (
                            bool(findings)
                            or any(result.is_anomaly for result in model_results)
                            or bool(behavioral_results)
                        ),
                        "maximum_model_score": max((result.score for result in model_results), default=None),
                    }
                )
            except Exception as exc:
                rows.append(
                    {
                        "path": relative_path,
                        "classification": classification,
                        "status": "failed",
                        "error": str(exc),
                        "detected": False,
                    }
                )

    processed = [row for row in rows if row["status"] == "processed"]
    report = {
        "source": "https://github.com/zeek/zeek/tree/master/testing/btest/Traces",
        "methodology": (
            "Attack labels are inferred conservatively from upstream fixture paths. "
            "These fixtures are regression/evaluation inputs and are not fitted as normal IsolationForest baseline data."
        ),
        "captures": len(rows),
        "processed": len(processed),
        "failed": len(rows) - len(processed),
        "detected": sum(bool(row["detected"]) for row in processed),
        "capture_detection_rate": (
            sum(bool(row["detected"]) for row in processed) / len(processed) if processed else 0.0
        ),
        "results": rows,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


@contextmanager
def readable_capture(path: Path, destination_dir: Path):
    if not path.name.lower().endswith(".gz"):
        yield path
        return
    destination_dir.mkdir(parents=True, exist_ok=True)
    destination = destination_dir / path.name[:-3]
    with gzip.open(path, "rb") as source, destination.open("wb") as target:
        shutil.copyfileobj(source, target)
    try:
        yield destination
    finally:
        destination.unlink(missing_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate attack-oriented Zeek btest captures.")
    parser.add_argument("--traces-root", type=Path, required=True)
    parser.add_argument("--model", type=Path, default=Path("ml/artifacts/isolation_forest.joblib"))
    parser.add_argument("--output", type=Path, default=Path("data/reports/zeek_btest_security.json"))
    args = parser.parse_args()
    report = evaluate_corpus(args.traces_root, args.model, args.output)
    print(
        f"processed {report['processed']}/{report['captures']} security fixtures; "
        f"detected {report['detected']} ({report['capture_detection_rate']:.1%})"
    )


if __name__ == "__main__":
    main()
