"""Anti-drift pins for docs/SERVICE-INTEGRATION.md (card t_32e224f7).

The integration document is the authority gateclerk's production plan cites.
These tests keep the two parts that would silently rot executable:

* every ``bash``/``sh`` example must parse with :mod:`shlex`, and it must not
  reference a secret through the environment (path variables are allowed);
* every exit code the document cites must be one of the public codes.
"""

from __future__ import annotations

import re
import shlex
from pathlib import Path

import pytest

from micro_notify import (
    EXIT_AUTH,
    EXIT_DAILY_CAP,
    EXIT_GUARD,
    EXIT_OK,
    EXIT_REMOTE,
    EXIT_USAGE,
)
from micro_notify import graph as graph_module
from micro_notify import teams as teams_module

# The retry budget every path pays. `teams` imports the cap from `graph`, so
# one constant governs both; the attempt count is declared twice and has to
# agree, or a caller sized for one path would be short on the other.
MAX_TRIES = graph_module.MAX_TRIES
RETRY_AFTER_CAP_SECONDS = graph_module.RETRY_AFTER_CAP_SECONDS

# The document spells the attempt count out, so it has to follow the constant.
_NUMBER_WORDS = {1: "one", 2: "two", 3: "three", 4: "four", 5: "five"}
ATTEMPT_WORD = _NUMBER_WORDS[MAX_TRIES]

DOC = Path(__file__).resolve().parents[1] / "docs" / "SERVICE-INTEGRATION.md"

# 130 is the shell convention for Ctrl-C (cli.py); it is not one of the
# design-section-4 constants but it is part of the process contract.
PUBLIC_EXIT_CODES = {
    EXIT_OK,
    EXIT_USAGE,
    EXIT_GUARD,
    EXIT_AUTH,
    EXIT_REMOTE,
    EXIT_DAILY_CAP,
    130,
}

# The Linux lanes make these environment variables paths, never values.
PATH_ONLY_ENV = {
    "MICRO_NOTIFY_CONFIG",
    "MICRO_NOTIFY_SECRETS",
    "MICRO_NOTIFY_SECRETS_DIR",
}

SECRET_NAME = re.compile(
    r"(SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE|CREDENTIAL|WEBHOOK|CERT|KEY)",
    re.IGNORECASE,
)
ENV_REF = re.compile(r"\$(?:\{)?([A-Za-z_][A-Za-z0-9_]*)(?:\})?")
FENCE = re.compile(
    r"^```(?P<lang>[A-Za-z0-9_-]+)\s*\n(?P<body>.*?)^```\s*$",
    re.MULTILINE | re.DOTALL,
)
EXIT_PROSE = re.compile(
    r"\bexit(?:s|ed)?\s+(?:with\s+)?(?:code\s+)?\*{0,2}(\d+)\b",
    re.IGNORECASE,
)
EXIT_TABLE_ROW = re.compile(r"^\|\s*`?(\d+)`?\s*\|", re.MULTILINE)


def _shell_blocks(text: str) -> list[str]:
    return [
        match.group("body")
        for match in FENCE.finditer(text)
        if match.group("lang").lower() in {"bash", "sh"}
    ]


def _shell_tokens(block: str) -> list[str]:
    """Tokenise a shell block line by line, joining backslash continuations."""
    block = re.sub(r"\\\n", " ", block)
    tokens: list[str] = []
    for line in block.splitlines():
        try:
            tokens.extend(shlex.split(line, comments=True, posix=True))
        except ValueError as exc:  # unbalanced quote in the document
            pytest.fail(f"shell example does not parse with shlex: {exc}")
    return tokens


def _secret_env_refs(tokens: list[str]) -> list[str]:
    bad: list[str] = []
    for token in tokens:
        for name in ENV_REF.findall(token):
            if name in PATH_ONLY_ENV:
                continue
            if SECRET_NAME.search(name):
                bad.append(f"${name}")
    return bad


def test_document_exists_and_keeps_its_binding_sections() -> None:
    text = DOC.read_text(encoding="utf-8")
    for heading in (
        "## 1. The interface: exec, exit code, JSON",
        "## 2. Commands and flags",
        "## 3. Exit codes and retry policy",
        "## 4. Worked example",
        "## 5. Container pattern",
        "## 6. Concurrency and shared state",
        "## 7. Secrets and configuration on Linux",
        "## 8. Audit",
        "## 9. Linux prerequisites",
        "## 10. Questions for the gateclerk deployment",
    ):
        assert heading in text, f"missing binding section: {heading}"


def test_shell_examples_never_carry_a_secret_value_through_the_environment() -> None:
    text = DOC.read_text(encoding="utf-8")
    blocks = _shell_blocks(text)
    assert blocks, "the document no longer has a bash/sh example to pin"

    offenders: list[str] = []
    for block in blocks:
        offenders.extend(_secret_env_refs(_shell_tokens(block)))
    assert not offenders, (
        "shell example references a secret through the environment; pass a "
        f"path variable instead: {', '.join(sorted(set(offenders)))}"
    )


def test_secret_env_detector_flags_a_fabricated_canary() -> None:
    """The check above must not be vacuous: a secret env name is rejected."""
    canary = ["mnotify", "mail", "send", "--body", "$MICRO_NOTIFY_WEBHOOK_URL"]

    assert _secret_env_refs(canary) == ["$MICRO_NOTIFY_WEBHOOK_URL"]


def _cited_exit_codes(text: str) -> set[int]:
    codes = {int(match) for match in EXIT_PROSE.findall(text)}

    # The policy table is the authoritative list; read its first column too.
    section = re.search(
        r"^## 3\. Exit codes and retry policy\s*$(.*?)(?=^## )",
        text,
        re.MULTILINE | re.DOTALL,
    )
    assert section is not None, "the exit-code policy section disappeared"
    codes.update(int(match) for match in EXIT_TABLE_ROW.findall(section.group(1)))
    return codes


def test_every_cited_exit_code_is_public() -> None:
    text = DOC.read_text(encoding="utf-8")
    cited = _cited_exit_codes(text)

    assert cited, "the document no longer cites any exit code"
    assert cited <= PUBLIC_EXIT_CODES, (
        "the document cites an exit code that is not part of the public "
        f"contract: {sorted(cited - PUBLIC_EXIT_CODES)}"
    )


def test_the_retry_table_covers_every_public_exit_code() -> None:
    text = DOC.read_text(encoding="utf-8")

    assert PUBLIC_EXIT_CODES <= _cited_exit_codes(text)


# --- Timeout guidance is a caller contract, so its arithmetic is pinned ------
# Two send paths used to be documented as honouring `Retry-After` "as sent",
# which stopped being true the moment both paths adopted Graph's 60 s cap. The
# budgets below are what a caller sizes its own exec timeout by, so they are
# derived from the shipped constants rather than restated from memory.
TIMEOUT_SECTION = re.compile(
    r"^### Timeout guidance\s*$(.*?)(?=^## |\Z)",
    re.MULTILINE | re.DOTALL,
)
TIMEOUT_BULLET = re.compile(
    r"^\*\s+\*\*(?P<name>[^*]+):\*\*\s+(?P<body>.*?)(?=^\*\s+\*\*|\Z)",
    re.MULTILINE | re.DOTALL,
)
PER_ATTEMPT_SECONDS = re.compile(r"(\d+)-second\s+(?:\w+\s+)?timeout")
EXEC_TIMEOUT = re.compile(r"use \*\*(\d+) s\*\* for the exec timeout")
WORST_CASE = re.compile(r"roughly (\d+) s worst case")
STALE_UNCAPPED = re.compile(r"Retry-After`? is honoured as sent", re.IGNORECASE)


def _timeout_bullets() -> dict[str, str]:
    text = DOC.read_text(encoding="utf-8")
    section = TIMEOUT_SECTION.search(text)
    assert section is not None, "the '### Timeout guidance' section disappeared"
    return {
        match.group("name").strip(): " ".join(match.group("body").split())
        for match in TIMEOUT_BULLET.finditer(section.group(1))
    }


def test_both_send_paths_agree_on_the_retry_budget() -> None:
    """The document gives one budget story, so both paths must share a budget."""
    assert teams_module.MAX_TRIES == MAX_TRIES, (
        f"teams allows {teams_module.MAX_TRIES} attempts but the documented "
        f"budget assumes {MAX_TRIES}"
    )
    assert teams_module.RETRY_AFTER_CAP_SECONDS == RETRY_AFTER_CAP_SECONDS


def test_timeout_guidance_never_resurrects_the_uncapped_retry_after() -> None:
    """No path may be documented as waiting out a `Retry-After` in full."""
    offenders = [name for name, body in _timeout_bullets().items() if STALE_UNCAPPED.search(body)]

    assert not offenders, (
        "documented as honouring Retry-After uncapped, but every send path "
        f"caps each wait at {RETRY_AFTER_CAP_SECONDS:g} s: {', '.join(offenders)}"
    )


def test_each_documented_budget_covers_the_shipped_retry_constants() -> None:
    """Each bullet's worst case must be attempts x timeout + the capped waits.

    The numbers are recomputed from `MAX_TRIES` and
    `RETRY_AFTER_CAP_SECONDS`, so a change to either has to land here too —
    this is the drift that left the Teams budgets below a wait they could not
    actually fit.
    """
    bullets = _timeout_bullets()
    assert set(bullets) == {"Mail", "Teams webhook", "Teams chat"}, (
        "the Timeout guidance bullets changed shape; the budget pin needs to "
        f"follow: {sorted(bullets)}"
    )

    for name, body in bullets.items():
        assert f"capped at {RETRY_AFTER_CAP_SECONDS:g} s" in body, (
            f"{name}: the bullet must name the {RETRY_AFTER_CAP_SECONDS:g} s "
            "cap the code applies"
        )
        assert f"up to {ATTEMPT_WORD} attempts" in body, (
            f"{name}: the bullet must state the {ATTEMPT_WORD} "
            f"({MAX_TRIES}) attempts the code allows"
        )

        per_attempt = PER_ATTEMPT_SECONDS.search(body)
        worst = WORST_CASE.search(body)
        exec_timeout = EXEC_TIMEOUT.search(body)
        assert per_attempt and worst and exec_timeout, (
            f"{name}: expected a '<n>-second timeout', a 'roughly <n> s worst "
            "case' and a 'use **<n> s** for the exec timeout' clause"
        )

        # A capped budget cannot exceed the cap, so the worst case is exactly
        # every attempt plus every wait at the cap.
        expected = MAX_TRIES * int(per_attempt.group(1)) + (MAX_TRIES - 1) * int(
            RETRY_AFTER_CAP_SECONDS
        )
        assert int(worst.group(1)) == expected, (
            f"{name}: says {worst.group(1)} s worst case, the shipped constants "
            f"give {expected} s ({MAX_TRIES} attempts x "
            f"{per_attempt.group(1)} s + {MAX_TRIES - 1} x "
            f"{RETRY_AFTER_CAP_SECONDS:g} s waits)"
        )
        assert int(exec_timeout.group(1)) > expected, (
            f"{name}: recommends a {exec_timeout.group(1)} s exec timeout for a "
            f"{expected} s worst case — the caller would own an ambiguous "
            "outcome on a slow retry"
        )
