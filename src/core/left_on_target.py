"""
src/core/left_on_target.py

What a run leaves on the target, named in one format (rule 7: who creates
cleans up or names in its result what is left).

One format for the three places that name it: a test's note (left_note), the
report's list of deletes that failed at teardown, and the entries the tests
register (TestContext.register_left_on_target). An entry is generic: a request
or an object, why it stays, the test that made it; this module knows no test.

    left_note(entries)                       the note of a test's entries
    left_summary(entries)                    its title and detail, for the report
    record_accepted_write(context, ...)      an accepted write a test does not undo

Dependency rule: imports from stdlib, structlog and src.core only.
"""

from __future__ import annotations

from collections import Counter
from urllib.parse import urlsplit

from src.core.context import TestContext
from src.core.models import EvidenceRecord, InfoNote, LeftOnTarget, ResponseCategory
from src.core.response_category import categorize

# Why an entry stays: the reasons the tool knows.
WHY_NO_DELETE: str = "its resource has no delete request"
WHY_DELETE_FAILED: str = "its delete did not succeed"
WHY_NOT_UNDONE: str = "the test does not undo an accepted write"
WHY_TEARDOWN_FAILED: str = "its delete at teardown did not succeed"
WHY_CREDENTIAL_NOT_REVOKED: str = (
    "a credential its login cannot revoke: it stays valid until it expires"
)

_CLOSING: str = "Remove them by hand if they matter (on a lab, its reset does)."


def left_summary(entries: list[LeftOnTarget]) -> tuple[str, str]:
    """
    The title and the detail that name the entries, the same for a note and the report.

    Identical entries (the same what and why: a burst of the same accepted
    request) are named once with their count, in the order first registered.
    The title gives the count only; each entry says what it is (a resource, an
    accepted request, a credential).

    Args:
        entries: What stays; at least one.

    Returns:
        (title, detail).

    Raises:
        ValueError: If entries is empty (nothing to name).
    """
    if not entries:
        raise ValueError("left_summary needs at least one entry")
    counts = Counter((e.what, e.why) for e in entries)
    named = [
        f"{what} ({why})" + (f", {count} times" if count > 1 else "")
        for (what, why), count in counts.items()
    ]
    title = f"Left on the target ({len(entries)})"
    detail = (
        "Created or changed on the target and not removed: " + "; ".join(named) + ". " + _CLOSING
    )
    return title, detail


def left_note(entries: list[LeftOnTarget]) -> list[InfoNote]:
    """
    The note of a test's result that names what it left (none when nothing).

    Args:
        entries: The test's entries (TestContext.take_left_on_target).

    Returns:
        One note, or an empty list.
    """
    if not entries:
        return []
    title, detail = left_summary(entries)
    return [InfoNote(title=title, detail=detail)]


def record_accepted_write(
    context: TestContext, test_id: str, record: EvidenceRecord, why: str = WHY_NOT_UNDONE
) -> bool:
    """
    Register a write the target accepted and the test does not undo.

    Only an answer of category SERVED (2xx) is registered: a refused write
    changed nothing. The entry names the method, the path with its query and
    the status, never the body; TestContext redacts the secrets it may hold.

    Args:
        context: The run's context (the registry).
        test_id: The test that sent it.
        record:  The request's evidence record.
        why:     Why it stays (default: the test does not undo it).

    Returns:
        True when registered (the write was accepted).
    """
    if categorize(record.response_status_code) != ResponseCategory.SERVED:
        return False
    parts = urlsplit(record.request_url)
    path = parts.path + (f"?{parts.query}" if parts.query else "")
    what = f"{record.request_method} {path} accepted ({record.response_status_code})"
    context.register_left_on_target(LeftOnTarget(test_id=test_id, what=what, why=why))
    return True
