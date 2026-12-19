"""scripts/generate_dev_env.py: never overwrite, never half-write, never print secrets."""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

import pytest

from tests.conftest import PROJECT_ROOT

_spec = importlib.util.spec_from_file_location(
    "generate_dev_env", PROJECT_ROOT / "scripts" / "generate_dev_env.py"
)
gen = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = gen  # dataclasses need the module registered
_spec.loader.exec_module(gen)

TEMPLATE = """# comment
DB_PASSWORD=__GENERATE__
DB_HOST=localhost
NEW_SECRET=__GENERATE__
NEW_SETTING=hello
"""


@pytest.fixture
def project(tmp_path: Path) -> Path:
    (tmp_path / ".env.example").write_text(TEMPLATE, encoding="utf-8")
    return tmp_path


def _values(path: Path) -> dict[str, str]:
    return dict(
        line.split("=", 1)
        for line in path.read_text(encoding="utf-8").splitlines()
        if "=" in line and not line.startswith("#")
    )


def test_create_fills_every_placeholder_with_a_distinct_strong_secret(project) -> None:
    generated = gen.create_env(project / ".env.example", project / ".env")

    values = _values(project / ".env")
    assert generated == ["DB_PASSWORD", "NEW_SECRET"]
    assert gen.PLACEHOLDER not in (project / ".env").read_text()
    assert values["DB_PASSWORD"] != values["NEW_SECRET"]
    assert len(values["DB_PASSWORD"]) >= 43  # 32 random bytes, base64url
    assert values["DB_HOST"] == "localhost"


def test_create_refuses_to_overwrite(project) -> None:
    (project / ".env").write_text("DB_PASSWORD=keep-me\n", encoding="utf-8")

    with pytest.raises(gen.EnvFileError):
        gen.create_env(project / ".env.example", project / ".env")
    assert (project / ".env").read_text() == "DB_PASSWORD=keep-me\n"


def test_add_missing_appends_only_new_variables_and_keeps_existing_bytes(project) -> None:
    original = "DB_PASSWORD=existing-secret-value\nDB_HOST=db.local\n"
    (project / ".env").write_text(original, encoding="utf-8")

    added = gen.add_missing(project / ".env.example", project / ".env")

    content = (project / ".env").read_text(encoding="utf-8")
    assert added == ["NEW_SECRET", "NEW_SETTING"]
    assert content.startswith(original)  # every existing byte untouched
    assert _values(project / ".env")["DB_HOST"] == "db.local"  # not reset to the template default
    assert _values(project / ".env")["NEW_SETTING"] == "hello"
    assert _values(project / ".env")["NEW_SECRET"] not in ("", gen.PLACEHOLDER)


def test_add_missing_is_a_no_op_when_complete(project) -> None:
    gen.create_env(project / ".env.example", project / ".env")
    before = (project / ".env").read_bytes()

    assert gen.add_missing(project / ".env.example", project / ".env") == []
    assert (project / ".env").read_bytes() == before


def test_failed_write_leaves_env_untouched_and_no_temp_file(project, monkeypatch) -> None:
    original = "DB_PASSWORD=existing\n"
    (project / ".env").write_text(original, encoding="utf-8")

    def broken_replace(*_args, **_kwargs):
        raise OSError("disk full (simulated)")

    monkeypatch.setattr(os, "replace", broken_replace)
    with pytest.raises(OSError):
        gen.add_missing(project / ".env.example", project / ".env")

    assert (project / ".env").read_text(encoding="utf-8") == original
    assert not list(project.glob(".env.tmp-*"))


def test_duplicate_variables_are_refused_without_changes(project) -> None:
    original = "DB_PASSWORD=a\nDB_PASSWORD=b\n"
    (project / ".env").write_text(original, encoding="utf-8")

    with pytest.raises(gen.EnvFileError, match="twice"):
        gen.add_missing(project / ".env.example", project / ".env")
    assert (project / ".env").read_text(encoding="utf-8") == original


def test_output_names_variables_but_never_values(project, capsys) -> None:
    (project / ".env").write_text("DB_PASSWORD=existing\n", encoding="utf-8")

    assert gen.main(["--add-missing"], root=project) == 0

    output = capsys.readouterr().out
    secret = _values(project / ".env")["NEW_SECRET"]
    assert "NEW_SECRET" in output and secret not in output and "existing" not in output


def test_temporary_files_are_git_ignored() -> None:
    import subprocess

    result = subprocess.run(
        ["git", "check-ignore", "--quiet", "--no-index", ".env.tmp-abc123"], cwd=PROJECT_ROOT, check=False
    )
    assert result.returncode == 0
