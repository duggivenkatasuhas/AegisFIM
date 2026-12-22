"""Tests for scripts/seed_team_users.py CLI helper."""

from pathlib import Path

import pytest

from app.auth import verify_password
from app.database import get_user_by_email
from scripts.seed_team_users import main, seed_team_users


def test_seed_team_users_create_skip_and_update(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify env-based seeding, graceful skip, --update-password, and zero secret output."""
    db_file = str(tmp_path / "team_seed.db")
    pw_map = {
        "AEGIS_PW_SUHAS": "SuhasStrongPass!2026",
        "AEGIS_PW_JANMANI": "JanmaniStrongPass!2026",
        "AEGIS_PW_KUSHAL": "KushalStrongPass!2026",
        "AEGIS_PW_SANAL": "SanalStrongPass!2026",
    }
    for env_key, pw_val in pw_map.items():
        monkeypatch.setenv(env_key, pw_val)

    # First run creates all 4 accounts
    assert main(["--db-path", db_file]) == 0
    out1 = capsys.readouterr().out
    assert "d.v.suhas@aegisfim.local" in out1
    assert "created" in out1
    for pw_val in pw_map.values():
        assert pw_val not in out1
    assert "scrypt$" not in out1

    suhas = get_user_by_email("d.v.suhas@aegisfim.local", db_path=db_file)
    assert suhas is not None
    assert suhas["role"] == "ADMIN"
    assert verify_password("SuhasStrongPass!2026", suhas["password_hash"]) is True

    # Second run skips existing users cleanly
    skipped_rows = seed_team_users(db_path=db_file, update_password=False)
    assert all(r["status"] == "skipped" for r in skipped_rows)

    # --update-password resets passwords cleanly
    monkeypatch.setenv("AEGIS_PW_SUHAS", "SuhasRotatedPass!2026")
    assert main(["--db-path", db_file, "--update-password"]) == 0
    out2 = capsys.readouterr().out
    assert "updated" in out2
    assert "SuhasRotatedPass!2026" not in out2

    suhas_updated = get_user_by_email("d.v.suhas@aegisfim.local", db_path=db_file)
    assert suhas_updated is not None
    assert verify_password("SuhasRotatedPass!2026", suhas_updated["password_hash"]) is True
