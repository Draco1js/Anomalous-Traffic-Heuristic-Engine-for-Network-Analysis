from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from backend.app.services.zeek import SUPPORTED_LOGS, parse_zeek_logs
from backend.app.schemas.network import FlowFeature
from ml.feature_engineering.features import build_flow_features


def discover_zeek_logs(log_dir: Path) -> list[Path]:
    return [path for name in SUPPORTED_LOGS if (path := log_dir / f"{name}.log").exists()]


def zeek_logs_to_features(paths: list[Path]) -> list[FlowFeature]:
    if not paths:
        raise ValueError("At least one Zeek JSON log path is required")
    return build_flow_features(parse_zeek_logs(paths))


def write_features_jsonl(features: list[FlowFeature], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as handle:
        for feature in features:
            handle.write(json.dumps(asdict(feature), sort_keys=True))
            handle.write("\n")


def export_features(paths: list[Path], output_path: Path) -> int:
    features = zeek_logs_to_features(paths)
    write_features_jsonl(features, output_path)
    return len(features)


def main() -> None:
    parser = argparse.ArgumentParser(description="Export FlowFeature JSONL from Zeek JSON logs.")
    parser.add_argument("--logs-dir", type=Path, help="Directory containing Zeek JSON conn/dns/http/weird logs.")
    parser.add_argument("--log", action="append", type=Path, default=[], help="Specific Zeek JSON log path. Can be repeated.")
    parser.add_argument("--output", type=Path, required=True, help="Output FlowFeature JSONL path.")
    args = parser.parse_args()

    paths = list(args.log)
    if args.logs_dir:
        paths.extend(discover_zeek_logs(args.logs_dir))
    paths = sorted(set(paths))
    count = export_features(paths, args.output)
    print(f"wrote {count} feature row(s) to {args.output}")


if __name__ == "__main__":
    main()
