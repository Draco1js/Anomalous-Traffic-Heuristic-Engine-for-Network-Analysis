from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path

from backend.app.schemas.network import FlowFeature, HostWindowFeature, NetworkInput
from backend.app.services.zeek import ZeekRunner
from ml.datasets.export_features import (
    FeatureType,
    OutputFormat,
    _format_from_path,
    write_features_csv,
    write_features_jsonl,
    zeek_logs_to_features,
)

PCAP_EXTENSIONS = {".pcap", ".pcapng"}


@dataclass(frozen=True)
class PcapExportResult:
    row_count: int
    processed_pcaps: tuple[Path, ...]
    failed_pcaps: tuple[tuple[Path, str], ...] = ()


def discover_pcaps(directories: list[Path], *, recursive: bool = False) -> list[Path]:
    pcaps: list[Path] = []
    for directory in directories:
        pattern = "**/*" if recursive else "*"
        pcaps.extend(
            path
            for path in directory.glob(pattern)
            if path.is_file() and path.suffix.lower() in PCAP_EXTENSIONS
        )
    return sorted(set(pcaps))


def export_pcaps(
    pcaps: list[Path],
    output_path: Path,
    *,
    feature_type: FeatureType = "host_window",
    output_format: OutputFormat | None = None,
    window_seconds: int = 60,
    logs_root: Path = Path("data/zeek_logs/training"),
    skip_failed: bool = False,
) -> PcapExportResult:
    if not pcaps:
        raise ValueError("At least one PCAP path is required")

    runner = ZeekRunner(output_root=logs_root)
    all_features: list[FlowFeature | HostWindowFeature] = []
    processed: list[Path] = []
    failures: list[tuple[Path, str]] = []

    for pcap in sorted(set(pcaps)):
        try:
            features = _pcap_to_features(
                pcap,
                runner=runner,
                feature_type=feature_type,
                window_seconds=window_seconds,
            )
        except Exception as exc:
            if not skip_failed:
                raise
            failures.append((pcap, str(exc)))
            continue
        all_features.extend(features)
        processed.append(pcap)

    resolved_format = output_format or _format_from_path(output_path)
    if resolved_format == "csv":
        write_features_csv(all_features, output_path)
    else:
        write_features_jsonl(all_features, output_path)

    return PcapExportResult(
        row_count=len(all_features),
        processed_pcaps=tuple(processed),
        failed_pcaps=tuple(failures),
    )


def _pcap_to_features(
    pcap: Path,
    *,
    runner: ZeekRunner,
    feature_type: FeatureType,
    window_seconds: int,
) -> list[FlowFeature] | list[HostWindowFeature]:
    if pcap.suffix.lower() not in PCAP_EXTENSIONS:
        raise ValueError(f"Unsupported PCAP extension: {pcap}")
    if not pcap.exists():
        raise FileNotFoundError(f"PCAP not found: {pcap}")

    input_source = NetworkInput(kind="pcap", location=pcap, display_name=pcap.name)
    log_paths = runner.run(input_source)
    run_id = pcap.stem
    return zeek_logs_to_features(
        log_paths,
        feature_type=feature_type,
        window_seconds=window_seconds,
        run_id=run_id,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Zeek on PCAPs and export feature rows for training.")
    parser.add_argument("--pcap", action="append", type=Path, default=[], help="Specific PCAP path. Can be repeated.")
    parser.add_argument("--pcap-dir", action="append", type=Path, default=[], help="Directory containing PCAPs.")
    parser.add_argument("--recursive", action="store_true", help="Search --pcap-dir recursively.")
    parser.add_argument("--output", type=Path, required=True, help="Output feature dataset path.")
    parser.add_argument("--feature-type", choices=["flow", "host_window"], default="host_window")
    parser.add_argument("--format", choices=["jsonl", "csv"], dest="output_format")
    parser.add_argument("--window-seconds", type=int, default=60)
    parser.add_argument("--logs-root", type=Path, default=Path("data/zeek_logs/training"))
    parser.add_argument("--skip-failed", action="store_true", help="Continue exporting when a PCAP fails Zeek parsing.")
    args = parser.parse_args()

    pcaps = list(args.pcap)
    pcaps.extend(discover_pcaps(args.pcap_dir, recursive=args.recursive))
    result = export_pcaps(
        sorted(set(pcaps)),
        args.output,
        feature_type=args.feature_type,
        output_format=args.output_format,
        window_seconds=args.window_seconds,
        logs_root=args.logs_root,
        skip_failed=args.skip_failed,
    )
    print(f"wrote {result.row_count} {args.feature_type} feature row(s) from {len(result.processed_pcaps)} PCAP(s)")
    if result.failed_pcaps:
        print(f"skipped {len(result.failed_pcaps)} failed PCAP(s)")


if __name__ == "__main__":
    main()
