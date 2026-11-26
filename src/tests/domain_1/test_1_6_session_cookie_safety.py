"""
src/tests/domain_1/test_1_6_session_cookie_safety.py

Test 1.6: guarantee "a session the target keeps in a cookie is kept safely".

One sub-test, cookie_attributes: every cookie the login response sets is read
from the login artefact (TestContext.login_artefact) and judged on four
properties:

    Secure    the cookie is not sent over plain HTTP (CWE-614);
    HttpOnly  the page's scripts cannot read it, so cross-site scripting
              cannot steal the session (CWE-1004);
    SameSite  another site cannot make the browser send it with a request it
              did not mean to (CWE-1275);
    prefix    the name starts with `__Host-` or `__Secure-`, so a subdomain
              or a plain-HTTP page cannot overwrite it (ASVS v5.0.0-3.3.1).

**Every cookie the login sets is judged, whatever its name.** A fixed list of
names (`session`, `sid`, `PHPSESSID`, `JSESSIONID`, `connect.sid`, ...) skips
exactly the cookie whose name nobody guessed. A cookie the
response is deleting (an empty value, `Max-Age=0`, a past `Expires`) is left
alone: it is being cleared, not issued.

This test sends no request of its own. The login has already happened, its
record is kept for the tests that read it, and the `Set-Cookie` headers in it
are the evidence.

What it does not check, and why. Session fixation (ASVS: the session
identifier changes when the user authenticates) needs a login that can be
repeated while carrying a cookie obtained before it. The prepared-resource
mechanism logs in once per role, and a form login with a CSRF token is not
something the tool can drive in a general way, so the check is left out and
named in the page's limitations rather than approximated.

Dependency rule: imports from stdlib, structlog and src.core, plus
src.tests.base.
"""

from __future__ import annotations

from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

import structlog

from src.core.client import SecurityClient
from src.core.context import ROLE_USER_A, TargetContext, TestContext
from src.core.evidence import EvidenceStore
from src.core.models import (
    Confidence,
    Finding,
    Outcome,
    Reference,
    Standard,
    TestResult,
    TestStrategy,
)
from src.core.models.resources import COOKIE_VALUE_PREFIX, CREDENTIAL_VALUE
from src.core.test_metadata import Effect, Need, OracleCase, TestInfo
from src.tests.base import BaseTest

log: structlog.BoundLogger = structlog.get_logger(__name__)

# The single sub-test.
_SUB_COOKIES: str = "cookie_attributes"

# The attributes judged: the detail each missing one is recorded under, its
# catalogue entry and the ASVS requirement that asks for it, so that a finding
# cites the two that are its own rather than the test's whole list.
_ATTRIBUTES: tuple[tuple[str, str, str, str], ...] = (
    ("secure", "COOKIE_WITHOUT_SECURE", "CWE-614", "v5.0.0-3.3.1"),
    ("httponly", "COOKIE_WITHOUT_HTTPONLY", "CWE-1004", "v5.0.0-3.3.4"),
    ("samesite", "COOKIE_WITHOUT_SAMESITE", "CWE-1275", "v5.0.0-3.3.2"),
    ("prefix", "COOKIE_WITHOUT_PREFIX", "CWE-614", "v5.0.0-3.3.1"),
)

# The `SameSite` values that restrict anything. `None` is a value the standard
# allows and it restricts nothing, so it counts as absent (RFC 6265bis).
_SAMESITE_RESTRICTING: frozenset[str] = frozenset({"strict", "lax"})
# The cookie-name prefixes browsers enforce (RFC 6265bis): ASVS v5.0.0-3.3.1
# asks for `__Secure-` when `__Host-` is not used.
_NAME_PREFIXES: tuple[str, ...] = ("__host-", "__secure-")

_ORACLE: tuple[OracleCase, ...] = (
    OracleCase(
        when="a cookie the login sets has `Secure`, `HttpOnly` (not asked of an anti-CSRF "
        "cookie), `SameSite=Strict` or `Lax`, and a `__Host-` or `__Secure-` name",
        outcome=Outcome.ENFORCED,
        detail="COOKIE_SAFE",
    ),
    *(
        OracleCase(
            when=f"{cookie} lacks {what}",
            outcome=Outcome.VIOLATION,
            detail=detail,
            confidence=confidence,
        )
        for cookie, confidence in (
            (
                "the cookie the configuration reads the credential from (`cookie:<name>`)",
                Confidence.CERTAIN,
            ),
            (
                "another cookie the login sets (whether it carries the session is not proven: it "
                "may be a load balancer's)",
                Confidence.FIRM,
            ),
        )
        for what, detail in (
            ("`Secure`", "COOKIE_WITHOUT_SECURE"),
            ("`HttpOnly` (its name has neither `csrf` nor `xsrf`)", "COOKIE_WITHOUT_HTTPONLY"),
            (
                "a restricting `SameSite` (absent, `None` or another value)",
                "COOKIE_WITHOUT_SAMESITE",
            ),
            ("a `__Host-` or `__Secure-` name prefix", "COOKIE_WITHOUT_PREFIX"),
        )
    ),
)

# Each one read on its source (rule 8): ASVS 3.3.1 asks for
# `Secure`, 3.3.4 for `HttpOnly` on a cookie that scripts must not read, and
# 3.3.2 for a `SameSite` value "according to the purpose of the cookie", which
# for a session cookie `None` is not.
_REFERENCES: tuple[Reference, ...] = (
    Reference(standard=Standard.OWASP_API_TOP10, id="API2:2023"),
    Reference(standard=Standard.ASVS, id="v5.0.0-3.3.1"),
    Reference(standard=Standard.ASVS, id="v5.0.0-3.3.2"),
    Reference(standard=Standard.ASVS, id="v5.0.0-3.3.4"),
    Reference(standard=Standard.CWE, id="CWE-614"),
    Reference(standard=Standard.CWE, id="CWE-1275"),
    Reference(standard=Standard.RFC, id="6265", section="4.1.2"),
)


class Test16SessionCookieSafety(BaseTest):
    """Test 1.6 -- whether the cookies a login sets protect the session they carry."""

    info = TestInfo(
        id="1.6",
        name="Session Cookie Safety",
        priority=3,
        strategy=TestStrategy.GREY_BOX,
        cwe="CWE-1004",
        references=_REFERENCES,
        tags=("authentication", "session"),
        needs=(Need.USER_ACCOUNT,),
        effect=Effect.READ_ONLY,
        sub_tests=(_SUB_COOKIES,),
        oracle=_ORACLE,
    )

    def execute(
        self,
        target: TargetContext,
        context: TestContext,
        client: SecurityClient,
        store: EvidenceStore,
    ) -> TestResult:
        """
        Judge the cookies the login response set.

        Args:
            target:  The run's target (unused: the evidence is the login's record).
            context: The run's context (the login artefact the engine obtained).
            client:  The run's HTTP client (unused: the test sends nothing).
            store:   The test's evidence store.

        Returns:
            self._finish(), or self._skip() when there was no login or it set
            no cookie.
        """
        # The login has already happened: the engine obtains the credential of
        # every account a test declares as a need before running it, so the
        # artefact is there whenever the role is configured as a login.
        del client
        artefact = context.login_artefact(ROLE_USER_A)
        if artefact is None:
            return self._skip(
                "No login artefact for role user_a: the credential does not come from a login "
                "(credentials.auth_type is not 'login'), so no login response can be read. A "
                "target that keeps its session in a cookie sets it on a login response."
            )
        cookies = [c for c in artefact.record.response_set_cookies if not _is_deletion(c)]
        if not cookies:
            return self._skip(
                f"The login response of role user_a (resource '{artefact.resource}') set no "
                "cookie (a cookie being cleared does not count): this target keeps no session in "
                "a cookie, so there is nothing to judge."
            )
        store.pin_evidence(artefact.record)
        session = _session_cookie(target, artefact.resource)
        for raw in cookies:
            self._judge_cookie(raw, artefact.resource, artefact.record.record_id, session)
        return self._finish()

    def _judge_cookie(
        self, raw: str, resource: str, evidence_ref: str, session: str | None
    ) -> None:
        """
        Judge one `Set-Cookie` of the login response.

        Args:
            raw:          The header as sent, already redacted in the record.
            resource:     The login resource that produced it.
            evidence_ref: The login record, as the finding's proof.
            session:      The name of the cookie the credential is read from, if
                          the configuration reads it from one.
        """
        name = raw.split("=", 1)[0].strip()
        carries_session = session is not None and name == session
        present = _attributes(raw)
        # An anti-CSRF cookie is read by the page's script on purpose (the
        # double-submit pattern): ASVS v5.0.0-3.3.4 asks HttpOnly only of a
        # cookie not meant for client-side scripts.
        script_read = any(marker in name.lower() for marker in _SCRIPT_READ_COOKIE_MARKERS)
        missing = [
            (detail, entry, requirement)
            for attribute, detail, entry, requirement in _ATTRIBUTES
            if not _restricts(attribute, present, name)
            and not (script_read and attribute == _HTTPONLY)
        ]
        if not missing:
            self._record(_SUB_COOKIES, Outcome.ENFORCED, "COOKIE_SAFE")
            return
        for detail, entry, requirement in missing:
            attribute = detail.removeprefix("COOKIE_WITHOUT_").lower()
            self._record(
                _SUB_COOKIES,
                Outcome.VIOLATION,
                detail,
                Finding(
                    title=f"Login cookie without {attribute}: {name}",
                    detail=(
                        f"The login of role user_a (resource '{resource}') sets the cookie "
                        f"'{name}' without a restricting `{attribute}` attribute. "
                        f"{_WHY[attribute]} Set it on every cookie that carries a session or a "
                        "credential. "
                        + (
                            "This cookie carries the session: the configuration reads the "
                            "credential from it."
                            if carries_session
                            else "Whether this cookie carries one is not proven here (an "
                            "infrastructure cookie, such as a load balancer's, needs none of this)."
                        )
                    ),
                    evidence_ref=evidence_ref,
                    # The header is the observed fact; that this cookie carries
                    # the session is not (a load balancer's or a CDN's cookie
                    # is set on the same response): CERTAIN only for the cookie
                    # the configuration reads the credential from, FIRM otherwise.
                    confidence=Confidence.CERTAIN if carries_session else Confidence.FIRM,
                    references=[
                        Reference(standard=Standard.CWE, id=entry),
                        Reference(standard=Standard.ASVS, id=requirement),
                    ],
                ),
            )


# The names of the cookies a page's script reads on purpose (anti-CSRF tokens,
# XSRF-TOKEN and csrftoken among them): HttpOnly is not asked of them.
_SCRIPT_READ_COOKIE_MARKERS: tuple[str, ...] = ("csrf", "xsrf")
_HTTPONLY: str = "httponly"

# Why each attribute matters, in the finding.
_WHY: dict[str, str] = {
    "secure": (
        "Without it the browser also sends the cookie over plain HTTP, where anyone on the path "
        "reads the session."
    ),
    "httponly": (
        "Without it the scripts of the page can read the cookie, so one cross-site scripting flaw "
        "hands over the session."
    ),
    "samesite": (
        "Without it, or with `SameSite=None`, another site can make the browser send the cookie "
        "with a request the user did not mean to make."
    ),
    "prefix": (
        "Without `__Host-` or `__Secure-` in its name, the browser does not guarantee it was set "
        "over HTTPS by this host, so a subdomain or a plain-HTTP page can overwrite it (ASVS "
        "v5.0.0-3.3.1)."
    ),
}


def _session_cookie(target: TargetContext, resource: str) -> str | None:
    """The cookie the login resource reads the credential from (`cookie:<name>`), if any."""
    definition = target.resources.get(resource)
    path = definition.values.get(CREDENTIAL_VALUE, "") if definition is not None else ""
    return path.removeprefix(COOKIE_VALUE_PREFIX) if path.startswith(COOKIE_VALUE_PREFIX) else None


def _attributes(raw: str) -> dict[str, str]:
    """
    The attributes of a `Set-Cookie`, lowercase, by name.

    Args:
        raw: The header as sent ("name=value; Path=/; Secure; HttpOnly").

    Returns:
        The attributes after the first part, their values lowercase; a
        valueless attribute maps to an empty string.
    """
    found: dict[str, str] = {}
    for part in raw.split(";")[1:]:
        key, _, value = part.strip().partition("=")
        if key:
            found[key.strip().lower()] = value.strip().lower()
    return found


def _restricts(attribute: str, present: dict[str, str], name: str) -> bool:
    """
    Whether one attribute is there and restricts something.

    Args:
        attribute: `secure`, `httponly`, `samesite`, or `prefix` (the name's).
        present:   The cookie's attributes.
        name:      The cookie's name.

    Returns:
        True when the attribute protects the cookie. `SameSite=None` does not.
    """
    if attribute == "prefix":
        return name.lower().startswith(_NAME_PREFIXES)
    if attribute not in present:
        return False
    if attribute == "samesite":
        return present[attribute] in _SAMESITE_RESTRICTING
    return True


def _is_deletion(raw: str) -> bool:
    """
    Whether a `Set-Cookie` is clearing a cookie instead of issuing one.

    A login often clears a stale cookie, and the attributes of a cookie being
    removed say nothing about how the session is kept.

    Args:
        raw: The header as sent.

    Returns:
        True when the value is empty, `Max-Age` is zero or negative, or
        `Expires` is in the past.
    """
    first = raw.split(";", 1)[0]
    _, _, value = first.partition("=")
    if not value.strip():
        return True
    present = _attributes(raw)
    max_age = present.get("max-age")
    if max_age is not None:
        try:
            return int(max_age) <= 0
        except ValueError:
            return False
    expires = present.get("expires")
    if expires:
        try:
            when = parsedate_to_datetime(expires)
        except (TypeError, ValueError):
            return False
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        return when <= datetime.now(UTC)
    return False
