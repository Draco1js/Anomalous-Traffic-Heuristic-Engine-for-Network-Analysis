from __future__ import annotations

import argparse
import json
from pathlib import Path

from ml.inference.model_loader import DEFAULT_MODEL_PATH


def write_default_rule_artifact(output_path: Path) -> None:
    with DEFAULT_MODEL_PATH.open("r", encoding="utf-8") as handle:
        artifact = json.load(handle)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as handle:
        json.dump(artifact, handle, indent=2, sort_keys=True)
        handle.write("\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Write the baseline JSON rule model artifact.")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("ml/artifacts/baseline_rules.json"),
        help="Path where the model artifact should be written.",
    )
    args = parser.parse_args()
    write_default_rule_artifact(args.output)


if __name__ == "__main__":
    main()
