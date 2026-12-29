"""Card 2026-12-29: a message that was sent must never look failed.

Four behaviours pinned here, each red on the pre-fix tree:

1. Post-send bookkeeping (audit append, daily-counter write) never crashes a
   successful send. The failure modes a pre-flight check can see (shadowed or
   unwritable paths) refuse *before* the send with exit 2; a failure that only
   happens once the message is on the wire prints a WARNING on stderr and the
   command still exits 0 — a caller that retries on non-zero must not be
   trained to double-send.
2. ``guard.record_send`` holds an exclusive lock across the counter's
   read *and* write, proven with real concurrent processes.
3. ``admin.runner.parse_json_result`` reads the exit code before trusting
   stdout: a failed ``az`` read that printed ``[]`` is an error, not
   "no application registered".
4. ``mnotify setup --force`` keeps the previous ``[limits]`` and
   ``[allow] addresses`` unless the flags say otherwise.

Placeholders only; no socket, no keychain binary, no real ``az`` call.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from micro_notify import cli, secrets
from micro_notify.admin.runner import CommandError, parse_json_result, run_json
from micro_notify import guard as guard_module
from micro_notify.commands import mail as mail_cmd
from micro_notify.commands import setup as setup_cmd
from micro_notify.commands import teams as teams_cmd
from micro_notify.config import (
    CONFIG_ENV_VAR,
    AllowConfig,
    Config,
    LimitsConfig,
    MailConfig,
    PathsConfig,
    TeamTarget,
    load_config,
    write_config,
)

EXIT_OK_CODE = 0
EXIT_USAGE_CODE = 2
GUID = "00000000-0000-0000-0000-000000000000"
CANARY_THUMBPRINT = "AABBCCDDEEFF00112233445566778899AABBCCDD"

MAIL_ARGV = ["mail", "send", "--to", "someone@example.com", "--subject", "s", "--body", "b"]


def fake_webhook_url() -> str:
    """A webhook-shaped URL assembled at runtime (leak-guard convention)."""
    return "https" + "://" + "workflows.placeholder" + ".invalid/triggers/x"


# --- Stubs for the two transports --------------------------------------------
def stub_mail_send(
    monkeypatch: pytest.MonkeyPatch, before_return: object = None
) -> list[dict]:
    """Replace ``commands.mail.send_mail``; record payloads, optional side effect."""
    calls: list[dict] = []

    def fake_send(*, mail, payload):
        calls.append(payload)
        if before_return is not None:
            before_return()  # type: ignore[operator]
        return SimpleNamespace(sender=None, request_id="req-stub")

    monkeypatch.setattr(mail_cmd, "send_mail", fake_send)
    return calls


def tripwire_mail_send(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """A send that fails the test if it is ever reached."""
    touched: list[str] = []

    def no_send(*, mail, payload):
        touched.append("send_mail was reached")
        raise AssertionError("send_mail was reached — pre-flight must refuse earlier")

    monkeypatch.setattr(mail_cmd, "send_mail", no_send)
    return touched


def poison_directory(path: Path):
    """Return a callback leaving ``path`` existing but unwritable."""

    def _poison() -> None:
        path.mkdir(parents=True, exist_ok=True)
        path.chmod(0o500)

    return _poison


def restore(path: Path) -> None:
    if path.exists():
        path.chmod(0o755)


# =============================================================================
# 1. A send that succeeded never exits non-zero over bookkeeping.
# =============================================================================
def test_counter_shadowed_by_directory_refuses_before_any_send(
    mnotify_config, monkeypatch, capsys
) -> None:
    """A counter path shadowed by a directory is caught before the POST.

    This one predates the pre-flight check: ``check`` reads the counter and
    fails closed (guard refusal, exit 3). Pinned so the new pre-flight never
    "fixes" the read path into assuming budget.
    """
    tripwire_mail_send(monkeypatch)
    counter = Path(mnotify_config).parent.parent / "state" / "counter.json"
    assert counter == load_config(mnotify_config).paths.counter_file
    counter.mkdir(parents=True)

    code = cli.main(MAIL_ARGV)
    capsys.readouterr()
    assert code == 3


def test_counter_readonly_parent_refuses_before_any_send(
    mnotify_config, monkeypatch, capsys
) -> None:
    """A counter that reads fine but cannot be written is caught before the POST.

    This is the case the pre-flight check exists for: the counter *read*
    succeeds, so the guard admits the send — only the write would fail, and by
    then the message would already be at Graph.
    """
    tripwire_mail_send(monkeypatch)
    state_dir = Path(mnotify_config).parent.parent / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    counter = load_config(mnotify_config).paths.counter_file
    counter.write_text(json.dumps({"date": guard_module.utc_today(), "count": 0}),
                       encoding="utf-8")
    state_dir.chmod(0o500)
    try:
        code = cli.main(MAIL_ARGV)
        err = capsys.readouterr().err
    finally:
        restore(state_dir)
    assert code == EXIT_USAGE_CODE
    assert "counter" in err.lower()


def test_unwritable_audit_refuses_before_any_send(
    mnotify_config, monkeypatch, capsys
) -> None:
    """The same pre-flight applies to the audit path."""
    tripwire_mail_send(monkeypatch)
    audit = Path(mnotify_config).parent.parent / "logs" / "sent.jsonl"
    assert audit == load_config(mnotify_config).paths.audit
    audit.mkdir(parents=True)

    code = cli.main(MAIL_ARGV)
    err = capsys.readouterr().err
    assert code == EXIT_USAGE_CODE
    assert "audit" in err.lower()


def test_mail_send_survives_counter_failure_after_send(
    mnotify_config, monkeypatch, capsys
) -> None:
    """State dir turns unwritable while the message is on the wire."""
    state_dir = Path(mnotify_config).parent.parent / "state"
    stub_mail_send(monkeypatch, before_return=poison_directory(state_dir))
    try:
        code = cli.main(MAIL_ARGV)
        captured = capsys.readouterr()
    finally:
        restore(state_dir)
    assert code == EXIT_OK_CODE
    assert "sent:" in captured.out
    assert "WARNING" in captured.err
    assert "counter" in captured.err.lower()


def test_mail_send_survives_audit_failure_after_send(
    mnotify_config, monkeypatch, capsys
) -> None:
    """Logs dir turns unwritable while the message is on the wire."""
    logs_dir = Path(mnotify_config).parent.parent / "logs"
    counter_file = load_config(mnotify_config).paths.counter_file
    stub_mail_send(monkeypatch, before_return=poison_directory(logs_dir))
    try:
        code = cli.main(MAIL_ARGV)
        captured = capsys.readouterr()
    finally:
        restore(logs_dir)
    assert code == EXIT_OK_CODE
    assert "sent:" in captured.out
    assert "WARNING" in captured.err
    assert "audit" in captured.err.lower()
    # The budget still gets spent: the counter write happens before the audit.
    assert json.loads(counter_file.read_text(encoding="utf-8"))["count"] == 1


def test_json_stdout_stays_one_document_on_bookkeeping_failure(
    mnotify_config, monkeypatch, capsys
) -> None:
    """An agent piping --json stdout still gets exactly one success document."""
    state_dir = Path(mnotify_config).parent.parent / "state"
    stub_mail_send(monkeypatch, before_return=poison_directory(state_dir))
    try:
        code = cli.main([*MAIL_ARGV, "--json"])
        captured = capsys.readouterr()
    finally:
        restore(state_dir)
    assert code == EXIT_OK_CODE
    document = json.loads(captured.out)
    assert document["ok"] is True
    assert document["outcome"] == "sent"
    assert "WARNING" in captured.err


def test_teams_send_survives_counter_failure_after_send(
    mnotify_config, fake_keychain, monkeypatch, capsys
) -> None:
    """Same law on the Teams path: the shared guardrail is the command, not the channel."""
    fake_keychain.seed(secrets.teams_account("alerts"), fake_webhook_url())
    state_dir = Path(mnotify_config).parent.parent / "state"

    def fake_post(url, payload, *, url_label):
        poison_directory(state_dir)()
        return SimpleNamespace(status=202)

    monkeypatch.setattr(teams_cmd, "post_card", fake_post)
    try:
        code = cli.main(["teams", "send", "alerts", "--text", "hello"])
        captured = capsys.readouterr()
    finally:
        restore(state_dir)
    assert code == EXIT_OK_CODE
    assert "sent" in captured.out
    assert "WARNING" in captured.err
    assert "counter" in captured.err.lower()


# =============================================================================
# 2. The daily counter's read and write are one locked step.
# =============================================================================
def test_record_send_serialises_two_real_processes(tmp_path: Path) -> None:
    """N processes x M record_send calls must land exactly N*M — no lost update.

    Real concurrent processes (card: "prove it with two real processes", six
    used for a wider overlap window). Without a lock the read-modify-write
    loses updates; with the lock the final count is exact.
    """
    counter = tmp_path / "state" / "counter.json"
    counter.parent.mkdir(parents=True)
    worker = Path(__file__).parent / "_counter_race_worker.py"
    src_root = Path(guard_module.__file__).resolve().parent.parent

    workers, iterations = 6, 25
    env = dict(os.environ, PYTHONPATH=str(src_root))
    start_at = time.time() + 1.0
    processes: list[tuple[subprocess.Popen, Path]] = []
    for index in range(workers):
        ready = tmp_path / f"ready-{index}"
        proc = subprocess.Popen(
            [sys.executable, str(worker), str(counter), str(iterations),
             f"{start_at:.6f}", str(ready)],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        processes.append((proc, ready))

    deadline = time.time() + 30.0
    for proc, ready in processes:
        while not ready.exists() and time.time() < deadline:
            time.sleep(0.01)
        assert ready.exists(), f"worker {proc.pid} never became ready"
    for proc, _ready in processes:
        stdout, stderr = "", ""
        try:
            rc = proc.wait(timeout=60)
            stdout, stderr = proc.stdout.read(), proc.stderr.read()
        finally:
            assert rc == 0, f"worker failed: {stderr}"
    assert stderr == ""

    final = json.loads(counter.read_text(encoding="utf-8"))
    assert final["count"] == workers * iterations


# =============================================================================
# 3. A failed az read is an error, not an empty answer.
# =============================================================================
def test_failed_read_printing_empty_list_is_not_an_answer() -> None:
    """rc!=0 with stdout "[]" is a failed read — never "no application there"."""
    result = SimpleNamespace(returncode=1, stdout="[]", stderr="Connection reset by peer")
    with pytest.raises(CommandError, match="exited 1"):
        parse_json_result(result, "az")


def test_run_json_raises_on_failed_read_with_json_stdout() -> None:
    """Same law through the run_json seam a find_app_id probe actually uses."""

    class Runner:
        def run(self, argv, *, stdin=None):
            return SimpleNamespace(returncode=3, stdout="[]", stderr="AADSTS50126")

    with pytest.raises(CommandError, match="'az' exited 3"):
        run_json(["az", "ad", "app", "list"], runner=Runner())


def test_zero_exit_empty_list_is_still_a_valid_answer() -> None:
    """rc==0 stdout "[]" means "there really are none" and must still parse."""
    result = SimpleNamespace(returncode=0, stdout="[]", stderr="")
    assert parse_json_result(result, "az") == []


# =============================================================================
# 4. setup --force keeps what it does not own.
# =============================================================================
SETUP_BASE = [
    "--tenant-id", GUID,
    "--client-id", GUID,
    "--sender", "noreply@example.com",
    "--auth", "certificate",
]


def setup_non_interactive(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(setup_cmd, "_is_tty", lambda: False)

    def no_prompt(*_args, **_kwargs):
        raise AssertionError("setup prompted in non-interactive mode")

    monkeypatch.setattr("builtins.input", no_prompt)
    monkeypatch.setattr(setup_cmd.getpass, "getpass", no_prompt)


def stub_certgen(monkeypatch: pytest.MonkeyPatch) -> None:
    from micro_notify.certgen import GeneratedCertificate

    def fake_generate(**kwargs):
        return GeneratedCertificate(
            private_key_pem="-----BEGIN " + "RSA PRIVATE KEY-----\nCANARY\n",
            public_key_pem="-----BEGIN " + "CERTIFICATE-----\nPUBLIC\n",
            certificate_thumbprint=CANARY_THUMBPRINT,
        )

    monkeypatch.setattr(setup_cmd.certgen, "generate_certificate", fake_generate)


@pytest.fixture
def force_setup(monkeypatch: pytest.MonkeyPatch):
    """Drive ``mnotify setup`` non-interactively with a stubbed cert generator."""
    setup_non_interactive(monkeypatch)
    stub_certgen(monkeypatch)
    return lambda *argv: cli.main(["setup", *argv])


def test_force_keeps_limits_and_addresses_when_not_given(
    tmp_path, monkeypatch, fake_keychain, force_setup
) -> None:
    """No flag touched [limits] or [allow] addresses — so they survive --force."""
    path = tmp_path / "config" / "config.toml"
    monkeypatch.setenv(CONFIG_ENV_VAR, str(path))
    write_config(
        Config(
            mail=MailConfig(tenant_id=GUID, client_id=GUID,
                            sender="noreply@example.com", auth="certificate"),
            allow=AllowConfig(domains=("example.com",),
                              addresses=("vip@partner.example.com",)),
            limits=LimitsConfig(max_recipients=2, daily_max=7, max_attach_mb=1),
            paths=PathsConfig(audit=tmp_path / "logs" / "sent.jsonl",
                              state_dir=tmp_path / "state"),
            teams_targets=(TeamTarget(name="alerts", kind="channel"),),
        ),
        path,
    )

    assert force_setup(*SETUP_BASE, "--gen-cert", "--force") == EXIT_OK_CODE

    reloaded = load_config(path)
    assert reloaded.limits == LimitsConfig(max_recipients=2, daily_max=7, max_attach_mb=1)
    assert reloaded.allow.addresses == ("vip@partner.example.com",)
    assert reloaded.allow.domains == ("example.com",)


def test_force_flag_domains_replace_domains_and_keep_addresses(
    tmp_path, monkeypatch, fake_keychain, force_setup
) -> None:
    """--allow-domain is a decision: it replaces domains — it is not about addresses."""
    path = tmp_path / "config" / "config.toml"
    monkeypatch.setenv(CONFIG_ENV_VAR, str(path))
    write_config(
        Config(
            mail=MailConfig(tenant_id=GUID, client_id=GUID,
                            sender="noreply@example.com", auth="certificate"),
            allow=AllowConfig(domains=("old.example",),
                              addresses=("vip@partner.example.com",)),
            limits=LimitsConfig(),
            paths=PathsConfig(audit=tmp_path / "logs" / "sent.jsonl",
                              state_dir=tmp_path / "state"),
        ),
        path,
    )

    assert force_setup(*SETUP_BASE, "--gen-cert", "--force",
                       "--allow-domain", "new.example") == EXIT_OK_CODE

    reloaded = load_config(path)
    assert reloaded.allow.domains == ("new.example",)
    assert reloaded.allow.addresses == ("vip@partner.example.com",)


def test_setup_without_previous_config_still_fails_closed(
    tmp_path, monkeypatch, fake_keychain, force_setup
) -> None:
    """No previous file: the fail-closed defaults are untouched by this fix."""
    path = tmp_path / "config" / "config.toml"
    monkeypatch.setenv(CONFIG_ENV_VAR, str(path))

    assert force_setup(*SETUP_BASE, "--gen-cert") == EXIT_OK_CODE

    reloaded = load_config(path)
    assert reloaded.allow == AllowConfig()
    assert reloaded.limits == LimitsConfig()
