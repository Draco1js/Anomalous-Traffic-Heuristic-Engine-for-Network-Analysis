from __future__ import annotations

import argparse
import csv
import json
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel

from backend.app.schemas.network import FlowFeature, HostWindowFeature
from backend.app.services.zeek import SUPPORTED_LOGS, parse_zeek_logs
from ml.feature_engineering.features import build_flow_features, build_host_window_features

FeatureType = Literal["flow", "host_window"]
OutputFormat = Literal["jsonl", "csv"]


def discover_zeek_logs(log_dir: Path) -> list[Path]:
    return [path for name in SUPPORTED_LOGS if (path := log_dir / f"{name}.log").exists()]


def zeek_logs_to_features(
    paths: list[Path],
    *,
    feature_type: FeatureType = "flow",
    window_seconds: int = 60,
    run_id: str | None = None,
) -> list[FlowFeature] | list[HostWindowFeature]:
    if not paths:
        raise ValueError("At least one Zeek JSON log path is required")
    records = parse_zeek_logs(paths)
    if feature_type == "host_window":
        return build_host_window_features(records, window_seconds=window_seconds, run_id=run_id)
    return build_flow_features(records)


def write_features_jsonl(features: list[Any], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as handle:
        for feature in features:
            handle.write(json.dumps(_feature_dict(feature), sort_keys=True))
            handle.write("\n")


def write_features_csv(features: list[Any], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    rows = [_feature_dict(feature) for feature in features]
    with output_path.open("w", encoding="utf-8", newline="") as handle:
        if not rows:
            return
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def export_features(
    paths: list[Path],
    output_path: Path,
    *,
    feature_type: FeatureType = "flow",
    output_format: OutputFormat | None = None,
    window_seconds: int = 60,
    run_id: str | None = None,
) -> int:
    features = zeek_logs_to_features(paths, feature_type=feature_type, window_seconds=window_seconds, run_id=run_id)
    resolved_format = output_format or _format_from_path(output_path)
    if resolved_format == "csv":
        write_features_csv(features, output_path)
    else:
        write_features_jsonl(features, output_path)
    return len(features)


def _feature_dict(feature: Any) -> dict[str, Any]:
    if isinstance(feature, BaseModel):
        return feature.model_dump()
    if is_dataclass(feature):
        return asdict(feature)
    raise TypeError(f"Unsupported feature type: {type(feature).__name__}")


def _format_from_path(path: Path) -> OutputFormat:
    return "csv" if path.suffix.lower() == ".csv" else "jsonl"


def main() -> None:
    parser = argparse.ArgumentParser(description="Export FlowFeature or HostWindowFeature rows from Zeek JSON logs.")
    parser.add_argument("--logs-dir", type=Path, help="Directory containing Zeek JSON conn/dns/http/weird logs.")
    parser.add_argument("--log", action="append", type=Path, default=[], help="Specific Zeek JSON log path. Can be repeated.")
    parser.add_argument("--output", type=Path, required=True, help="Output feature dataset path.")
    parser.add_argument("--feature-type", choices=["flow", "host_window"], default="flow")
    parser.add_argument("--format", choices=["jsonl", "csv"], dest="output_format")
    parser.add_argument("--window-seconds", type=int, default=60)
    parser.add_argument("--run-id", help="Capture/session identifier to preserve in host-window exports.")
    args = parser.parse_args()

    paths = list(args.log)
    if args.logs_dir:
        paths.extend(discover_zeek_logs(args.logs_dir))
    paths = sorted(set(paths))
    count = export_features(
        paths,
        args.output,
        feature_type=args.feature_type,
        output_format=args.output_format,
        window_seconds=args.window_seconds,
        run_id=args.run_id,
    )
    print(f"wrote {count} {args.feature_type} feature row(s) to {args.output}")


if __name__ == "__main__":
    main()
