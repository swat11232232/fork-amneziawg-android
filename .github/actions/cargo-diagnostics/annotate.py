"""Turn a captured cargo log into GitHub workflow annotations.

Used by `.github/actions/cargo-diagnostics/action.yml`. The runner log for a failed
job is not always downloadable after the fact, and a bare "Process completed with
exit code 101" tells nobody anything, so the useful lines are lifted into check
annotations while the job is still alive.

`cargo --message-format short` prints one line per diagnostic, with the location
first:

    src/pq.rs:227:25: error[E0308]: mismatched types: expected `&[u8]`, found ...

so the location anchor must be optional; matching only `^error:` finds nothing.
"""

from __future__ import annotations

import pathlib
import re
import sys

DIAGNOSTIC = re.compile(
    r"^(?P<loc>\S+\.rs:\d+:\d+: )?(?P<kind>error|warning)(?P<code>\[[A-Za-z0-9_]+\])?: "
)
# Gradle failures look nothing like cargo failures: the useful lines are the failing
# task, the "What went wrong" block, and the JVM exception that came out of a test.
GRADLE = re.compile(
    r"^> Task .*FAILED$"
    r"|^FAILURE:"
    r"|^What went wrong:"
    r"|^Execution failed for task"
    r"|^e: |^error: "
    r"|^Caused by:"
    r"|[A-Za-z.]*(UnsatisfiedLinkError|NoSuchMethodError|NoClassDefFoundError|TestNotFoundException)"
    r"|^No tests found for given includes"
    r"|^org\.amnezia\..*(FAILED|Error)"
)

# Lines are stripped before matching, so `left:`/`right:` must not be anchored to
# the indentation cargo and the panic printer add.
TEST_FAILURE = re.compile(
    r"^test \S+ \.\.\. FAILED$"
    r"|^---- \S+ stdout ----$"
    r"|^thread .* panicked"
    r"|^assertion .* failed"
    r"|^left:"
    r"|^right:"
    r"|^failures:$"
    r"|^test result:"
    r"|^caused by:"
)


def emit(level: str, title: str, message: str) -> None:
    # https://docs.github.com/actions/using-workflows/workflow-commands-for-github-actions
    sys.stdout.write(
        f"::{level} title={title}::{message}%0A"
        .replace("\r", "")
        .replace("%0A%0A", "%0A")[:1_200]
        + "\n"
    )


def main() -> int:
    log_path = pathlib.Path(sys.argv[1])
    title = sys.argv[2] if len(sys.argv) > 2 else "Rust"
    if not log_path.exists():
        emit("notice", title, f"no captured log at {log_path}")
        return 0

    seen: set[str] = set()
    errors = 0
    warnings = 0
    notices = 0
    for raw in log_path.read_text(errors="replace").splitlines():
        line = raw.strip()
        if not line or line in seen:
            continue
        match = DIAGNOSTIC.match(line)
        is_test_failure = bool(TEST_FAILURE.search(line)) or bool(GRADLE.search(line))
        if not match and not is_test_failure:
            continue
        if match and "generated" in line:
            continue
        seen.add(line)
        message = line.replace("%", "%25")
        if match and match.group("kind") == "error":
            errors += 1
            if errors <= 25:
                emit("error", title, message)
        elif is_test_failure:
            notices += 1
            if notices <= 15:
                emit("error", f"{title} test", message)
        else:
            warnings += 1
            if warnings <= 15:
                emit("warning", title, message)

    if not seen:
        tail = [line.strip() for line in log_path.read_text(errors="replace").splitlines()][-15:]
        for line in tail:
            if line:
                emit("notice", title, line.replace("%", "%25")[:400])
    emit(
        "notice",
        title,
        f"summary: {errors} errors, {warnings} warnings, {notices} test diagnostics",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
