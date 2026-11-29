"""`ogar user …` CLI: local accounts (password via hidden prompt or stdin) and API tokens."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import create_async_engine
from typer.testing import CliRunner

from ogar.cli.main import app
from ogar.config import ApiConfig
from ogar.db.models import Base, LoginSessionRow
from ogar.db.session import make_session_factory
from ogar.services import accounts

PW = "correct horse battery"


@pytest.fixture
def cfg(tmp_path: Path) -> list[str]:
    db = tmp_path / "ogar.db"

    async def schema() -> None:
        engine = create_async_engine(f"sqlite+aiosqlite:///{db}")
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        await engine.dispose()

    asyncio.run(schema())
    path = tmp_path / "config.yaml"
    path.write_text(f"database: {{url: 'sqlite+aiosqlite:///{db}'}}\n", encoding="utf-8")
    return ["--config", str(path)]


def run(args: list[str], cfg: list[str], stdin: str | None = None) -> tuple[int, str]:
    result = CliRunner().invoke(app, ["user", *args, *cfg], input=stdin)
    return result.exit_code, result.output


def db_url(cfg: list[str]) -> str:
    return "sqlite+aiosqlite:///" + str(Path(cfg[1]).parent / "ogar.db")


def test_create_with_stdin_then_login(cfg: list[str]) -> None:
    code, out = run(["create", "Anna", "--role", "analyst", "--password-stdin"], cfg, PW + "\n")
    assert code == 0, out
    assert "anna" in out and PW not in out
    code, out = run(["list"], cfg)
    assert code == 0 and "anna" in out and "enabled" in out and "never" in out
    assert "API tokens" in out


def test_create_with_hidden_prompt_asks_twice(cfg: list[str]) -> None:
    code, out = run(["create", "anna", "--role", "lead"], cfg, f"{PW}\n{PW}\n")
    assert code == 0, out
    assert PW not in out


def test_prompt_mismatch_is_refused(cfg: list[str]) -> None:
    # typer re-asks on a mismatch; with input exhausted the command aborts without creating
    code, _ = run(["create", "anna", "--role", "analyst"], cfg, f"{PW}\nsomething else entirely\n")
    assert code != 0
    _, out = run(["list"], cfg)
    assert "anna" not in out


def test_short_password_refused(cfg: list[str]) -> None:
    code, out = run(["create", "anna", "--role", "analyst", "--password-stdin"], cfg, "short\n")
    assert code == 1 and "password" in out.lower()
    _, listing = run(["list"], cfg)
    assert "anna" not in listing


def test_empty_stdin_refused(cfg: list[str]) -> None:
    code, out = run(["create", "anna", "--role", "analyst", "--password-stdin"], cfg, "")
    assert code == 1 and "stdin" in out


def test_password_is_not_a_command_line_option(cfg: list[str]) -> None:
    code, _ = run(["create", "anna", "--role", "analyst", "--password", PW], cfg)
    assert code != 0


def test_duplicate_and_bad_role_are_errors(cfg: list[str]) -> None:
    assert run(["create", "anna", "--role", "analyst", "--password-stdin"], cfg, PW + "\n")[0] == 0
    code, out = run(["create", "anna", "--role", "analyst", "--password-stdin"], cfg, PW + "\n")
    assert code == 1 and "already exists" in out
    code, out = run(["create", "bob", "--role", "root", "--password-stdin"], cfg, PW + "\n")
    assert code == 1 and "role" in out


def test_passwd_disable_enable_role_and_sessions(cfg: list[str]) -> None:
    run(["create", "anna", "--role", "analyst", "--password-stdin"], cfg, PW + "\n")

    async def sign_in() -> str:
        engine = create_async_engine(db_url(cfg))
        try:
            async with make_session_factory(engine)() as session:
                result = await accounts.login(
                    session, username="anna", password=PW, api=ApiConfig(),
                    throttle=accounts.Throttle(),
                )  # fmt: skip
                await session.commit()
                return result.token
        finally:
            await engine.dispose()

    async def live_sessions() -> int:
        engine = create_async_engine(db_url(cfg))
        try:
            async with make_session_factory(engine)() as session:
                rows = (await session.execute(select(LoginSessionRow))).scalars().all()
                return sum(1 for r in rows if not r.revoked)
        finally:
            await engine.dispose()

    asyncio.run(sign_in())
    assert asyncio.run(live_sessions()) == 1
    code, out = run(["disable", "anna"], cfg)
    assert code == 0 and "disabled" in out
    assert asyncio.run(live_sessions()) == 0
    assert "disabled" in run(["list"], cfg)[1]
    assert "enabled" in run(["enable", "anna"], cfg)[1]

    asyncio.run(sign_in())
    code, out = run(["passwd", "anna", "--password-stdin"], cfg, "another long password\n")
    assert code == 0 and "another long password" not in out
    assert asyncio.run(live_sessions()) == 0

    code, out = run(["role", "anna", "--role", "admin"], cfg)
    assert code == 0 and "admin" in run(["list"], cfg)[1]
    assert run(["role", "ghost", "--role", "admin"], cfg)[0] == 1
    assert run(["disable", "ghost"], cfg)[0] == 1


def test_list_shows_api_tokens_apart_from_accounts(cfg: list[str]) -> None:
    code, out = run(["add", "ci-bot", "--role", "viewer"], cfg)
    assert code == 0 and "API TOKEN" not in out  # the token itself is printed once
    run(["create", "anna", "--role", "analyst", "--password-stdin"], cfg, PW + "\n")
    assert run(["revoke", "ci-bot"], cfg)[0] == 0
    _, out = run(["list"], cfg)
    accounts_part, tokens_part = out.split("API tokens")
    assert "anna" in accounts_part and "ci-bot" not in accounts_part
    assert "ci-bot" in tokens_part and "revoked" in tokens_part


def test_help_texts_distinguish_token_from_account() -> None:
    wide = {"COLUMNS": "200"}
    # Rich wraps on an 80-column terminal even when COLUMNS is set, so match the words
    # after collapsing whitespace.
    add = " ".join(CliRunner().invoke(app, ["user", "add", "--help"], env=wide).output.split())
    create = " ".join(
        CliRunner().invoke(app, ["user", "create", "--help"], env=wide).output.split()
    )
    assert "API TOKEN" in add and "user create" in add
    assert "ACCOUNT" in create and "UI" in create
