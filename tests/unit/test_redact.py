from __future__ import annotations

import pytest

from ogar.evidence.redact import clean_entities, clean_text, redact_secrets, redact_value

R = "<redacted>"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (
            r"wmic /node:192.0.2.5 /user:CORP\admin /password:Sup3rS3cret process call create x",
            rf"wmic /node:192.0.2.5 /user:CORP\admin /password:{R} process call create x",
        ),
        ("net use /user:x /pass:abc123", f"net use /user:x /pass:{R}"),
        ('tool /PASSWORD:"two words" /next', f"tool /PASSWORD:{R} /next"),
        (
            r"SCHTASKS /Create /S 192.0.2.7 /RU CORP\svc /RP Hunter2! /TN t /TR c",
            rf"SCHTASKS /Create /S 192.0.2.7 /RU CORP\svc /RP {R} /TN t /TR c",
        ),
        (
            r"schtasks /create /ru CORP\svc /rp 'pa ss' /tn t",
            rf"schtasks /create /ru CORP\svc /rp {R} /tn t",
        ),
        ("net use \\\\host\\ipc$ /U:bob /P Secret1", f"net use \\\\host\\ipc$ /U:bob /P {R}"),
        ("tool /U bob /P Secret1 /x", f"tool /U bob /P {R} /x"),
        ("Invoke-X -Password Secret1 -Other 2", f"Invoke-X -Password {R} -Other 2"),
        ("Invoke-X -Password:Secret1", f"Invoke-X -Password:{R}"),
        ("tool --password Secret1 run", f"tool --password {R} run"),
        ("tool --password=Secret1 run", f"tool --password={R} run"),
        ("tool --PASSWORD 'a b' run", f"tool --PASSWORD {R} run"),
        ("Server=db;User=sa;Password=Secret1;Db=x", f"Server=db;User=sa;Password={R};Db=x"),
        ("curl http://x/?user=a&pwd=Secret1&b=2", f"curl http://x/?user=a&pwd={R}&b=2"),
        ("cfg password = 'Secret 1'", f"cfg password = {R}"),
        (
            'ConvertTo-SecureString "Secret1" -AsPlainText -Force',
            f"ConvertTo-SecureString {R} -AsPlainText -Force",
        ),
        (
            "ConvertTo-SecureString -AsPlainText -Force 'Secret1'",
            f"ConvertTo-SecureString -AsPlainText -Force {R}",
        ),
        (
            'ConvertTo-SecureString -String "Secret1" -AsPlainText',
            f"ConvertTo-SecureString -String {R} -AsPlainText",
        ),
        ("net user backdoor P@ssw0rd1 /add", f"net user backdoor {R} /add"),
        ("net1 user backdoor 'P ss' /add /domain", f"net1 user backdoor {R} /add /domain"),
        (
            r"net use \\192.0.2.9\c$ Secret1 /user:CORP\bob",
            rf"net use \\192.0.2.9\c$ {R} /user:CORP\bob",
        ),
        (
            r"net use Z: \\192.0.2.9\c$ Secret1 /user:CORP\bob",
            rf"net use Z: \\192.0.2.9\c$ {R} /user:CORP\bob",
        ),
        ("Authorization: Bearer abc.def.ghi", f"Authorization: Bearer {R}"),
        ("authorization: basic dXNlcjpwdw==", f"authorization: basic {R}"),
        ("GET /x?api_key=K123&a=1", f"GET /x?api_key={R}&a=1"),
        ("apikey=K123 x", f"apikey={R} x"),
        ("run token=T0k3n; next", f"run token={R}; next"),
    ],
)
def test_redacts_value(raw: str, expected: str) -> None:
    assert redact_secrets(raw) == expected


@pytest.mark.parametrize(
    "text",
    [
        r"C:\Users\x\password-manager\pm.exe --start",
        r"C:\Tools\passwords.txt opened",
        "msbuild app.sln /p:Configuration=Release /p:Password",
        "msbuild /P Foo",  # /P without a user switch on the line
        "net user bob /add",
        "net user bob /domain",
        "net user",
        r"net use \\192.0.2.9\c$ /user:CORP\bob",
        "Invoke-X -Password $secure",
        "schtasks /RU SYSTEM /RP *",
        "Get-ADDefaultDomainPasswordPolicy MaxPasswordAge=30",
        "passwordless=true",
        "ConvertTo-SecureString",
        "cmd /c whoami",
        "",
    ],
)
def test_leaves_alone(text: str) -> None:
    assert redact_secrets(text) == text


def test_idempotent_and_multiline() -> None:
    raw = "a /password:one\nb /U x /P two\nc"
    once = redact_secrets(raw)
    assert once == f"a /password:{R}\nb /U x /P {R}\nc"
    assert redact_secrets(once) == once


def test_p_switch_user_must_be_on_the_same_line() -> None:
    assert redact_secrets("tool /U bob\ntool /P Secret1") == "tool /U bob\ntool /P Secret1"


def test_quoted_command_keeps_closing_quote() -> None:
    assert redact_secrets('cmd /c "wmic /password:abc"') == f'cmd /c "wmic /password:{R}"'


def test_redact_value_walks_containers() -> None:
    value = {"a": ["x /password:p", 1], "b": {"c": "ok"}, "d": None}
    assert redact_value(value) == {"a": [f"x /password:{R}", 1], "b": {"c": "ok"}, "d": None}


def test_clean_text_strips_loop_suffix_and_secrets() -> None:
    raw = "found wmic /password:abc [4 step(s) left]"
    assert clean_text(raw) == f"found wmic /password:{R}"
    tail = "done [2 step(s) left] Record your conclusions and call the finishing tool NOW."
    assert clean_text(tail) == "done"


def test_clean_entities_drops_secret_only_and_secret_bearing() -> None:
    entities = ["host-1", "/password:hunter2", R, f"wmic /password:{R}", "", " 192.0.2.5 "]
    assert clean_entities(entities) == ["host-1", "192.0.2.5"]
