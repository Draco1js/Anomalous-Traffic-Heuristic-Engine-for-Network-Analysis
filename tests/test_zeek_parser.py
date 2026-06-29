from pathlib import Path

import pytest

from backend.app.services.zeek import parse_zeek_json_log


def test_parse_zeek_json_log_skips_comments_and_blank_lines(tmp_path: Path) -> None:
    log = tmp_path / "conn.log"
    log.write_text(
        "\n#fields ignored\n"
        '{"uid":"C1","id.orig_h":"10.0.0.1","id.resp_h":"8.8.8.8"}\n',
        encoding="utf-8",
    )

    records = parse_zeek_json_log(log)

    assert len(records) == 1
    assert records[0].log_type == "conn"
    assert records[0].fields["uid"] == "C1"


def test_parse_zeek_json_log_reports_invalid_json_line(tmp_path: Path) -> None:
    log = tmp_path / "conn.log"
    log.write_text("{bad json}\n", encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid JSON"):
        parse_zeek_json_log(log)
