"""
src/tests/domain_1/test_1_7_authentication_resistance.py

Test 1.7: guarantee "the endpoint that authenticates a caller does not say
whether an account exists, and does not let a caller go on guessing".

Two sub-tests:

    account_enumeration  a failed authentication for an account that exists
                         answers differently from one for an account that does
                         not, by what it says or by how long it takes;
    repeated_attempts    consecutive failed attempts are slowed, blocked or
                         answered 429.

Why the status code is not enough. On the labs every
case answers 401, and yet both targets say which accounts exist. crAPI answers
`Invalid Credentials` in 102 ms for an account that exists and `Given Email is
not registered!` in 14 ms for one that does not; Forgejo answers `user's
password is invalid` in about 400 ms against `user does not exist` in about
10 ms. The password hash is only verified when there is a password to verify,
which is what makes the answer slow, so the duration is a second oracle
independent of the words. Both are compared here: what the answer says and how long it took.

What the answer says is compared on the **body itself**, with the submitted
account name and password masked, not on the shared fingerprint of
src/core/references.py: that fingerprint keeps the keys of a JSON body and not
their values, and crAPI answers both cases with the same four keys and a
different `message` (where the fingerprint sees no difference). Before the two
are compared, the three readings of each case must agree with each other, so
that a body carrying a request id or a timestamp is reported as unstable
instead of as a disclosure.

How a failed attempt is built, on any target. The operator already declares
how to log in, as the login resource of their configuration
(`credentials.login_resource`): its method, path, body and authentication,
with the placeholders `{username}` and `{password}`. This test fills those
placeholders with values of its own instead of the role's account, so it needs
no knowledge of the target's login and no parameter: a wrong password for the
operator's own account, and an account name that cannot exist.

What is probed, and what is deliberately not.

    - the repeated attempts all go to an account that **cannot exist**, so no
      account of the operator's can be locked out. What is measured is
      therefore the limit the endpoint applies per caller, not the lockout of
      one account;
    - the bound is 101 attempts, one past the upper bound NIST SP 800-63B-4
      section 3.2.2 sets for consecutive failures "on a single subscriber
      account" (100), so that "no limit appeared" rests on a published number.
      That rule is per account, which this test does not probe: what an
      unlimited series shows is the absence of a per-caller limit, the control
      against credential stuffing and brute force of ASVS v5.0.0-6.3.1;
    - three failed attempts are sent with the operator's real account, for
      the comparison: three timings of each case
      are taken and the median kept, since one reading of a duration is noise.

Dependency rule: imports from stdlib, structlog and src.core, plus
src.tests.base and src.tests.helpers.
"""

from __future__ import annotations

import base64
import re
import statistics

import structlog

from src.core.assessment_test import category_of
from src.core.client import SecurityClient
from src.core.context import ROLE_USER_A, TargetContext, TestContext
from src.core.evidence import EvidenceStore
from src.core.exceptions import SecurityClientError
from src.core.gateway.base import CONCEPT_RATE_LIMITS, CONCEPT_ROUTES
from src.core.models import (
    PLACEHOLDER_PASSWORD,
    PLACEHOLDER_RANDOM,
    PLACEHOLDER_USERNAME,
    Confidence,
    CreateRequest,
    EvidenceRecord,
    Finding,
    Outcome,
    Reference,
    ResourceAuth,
    ResponseCategory,
    Standard,
    TestResult,
    TestStrategy,
)
from src.core.references import random_token
from src.core.response_category import UNINFORMATIVE_CATEGORIES
from src.core.templating import render
from src.core.test_metadata import DecisiveAnswer, Effect, Need, OracleCase, TestInfo
from src.tests.base import BaseTest
from src.tests.helpers.auth_base import role_account
from src.tests.helpers.route_limits import limits_for_request

log: structlog.BoundLogger = structlog.get_logger(__name__)

# The sub-tests, in the order the page lists them.
_SUB_ENUMERATION: str = "account_enumeration"
_SUB_ATTEMPTS: str = "repeated_attempts"

# How many consecutive failed attempts are sent to the account that cannot
# exist: one past the upper bound NIST SP 800-63B-4 section 3.2.2 sets per
# account ("no more than 100"), borrowed as the bound of a per-caller series
# (NIST's rule itself is per account, not probed here). Not a parameter: the
# number comes from the standard, not from taste.
_MAX_ATTEMPTS: int = 101

# How many times each of the two failed attempts is repeated for the timing
# comparison, and the factor by which the medians must differ before the
# difference is called an oracle. One reading of a duration is noise; the
# labs differ by 7 times (crAPI) to 40 times (Forgejo).
_TIMING_READINGS: int = 3
_TIMING_FACTOR: float = 3.0

# Below this, two medians are not compared at all: on a fast local target the
# whole answer is a few milliseconds and the ratio of two small numbers says
# nothing.
_TIMING_FLOOR_MS: float = 5.0
# Every reading for the existing account slower than every other reading by at
# least this much is a difference as well: a ratio alone hides a password hash
# of ~70 ms behind a remote target's ~100 ms round trip (1.7 times).
_TIMING_GAP_MS: float = 40.0

# How a deliberate slowdown of repeated attempts is told from the ordinary
# variation of a fast target. The baseline is the median of the first
# _BASELINE_ATTEMPTS answers; an answer counts as slowed only when it is both a
# factor above that baseline and at least _SLOWDOWN_FLOOR_MS in absolute terms,
# and when _SLOW_CONFIRMATIONS answers in a row are. On crAPI,
# against a measured baseline of 4.6 ms, a single answer of 30.75 ms would
# otherwise read as a limit, a PASS claimed where there is no control; a throttle worth
# the name costs a caller far more than that.
_BASELINE_ATTEMPTS: int = 10
_SLOWDOWN_FLOOR_MS: float = 250.0
_SLOW_CONFIRMATIONS: int = 2
# A block (403, 423, or a 401 that now says "too many attempts") is an answer
# that changes and stays changed: this many consecutive answers identical to
# each other and different from the first one, by status or by masked body. A
# body that differs on every request (a request id) never repeats, so it is
# never taken for a block.
_BLOCK_CONFIRMATIONS: int = 3

# The header that carries HTTP Basic, and its scheme.
_AUTHORIZATION_HEADER: str = "Authorization"
_BASIC_PREFIX: str = "Basic "

# What the submitted name is replaced by before two answers are compared, and
# the runs of digits collapsed with it.
_MASK: str = "<submitted>"
_DIGITS: re.Pattern[str] = re.compile(r"\d+")

# Each one read on its source (rule 8). ASVS 6.3.8 is this test
# written out: "valid users cannot be deduced from failed authentication
# challenges, such as by basing on error messages, HTTP response codes, or
# different response times"; 6.3.1 asks for the controls against credential
# stuffing and brute force; NIST SP 800-63B-4 section 3.2.2 sets the limit of
# 100 consecutive failures.
_REFERENCES: tuple[Reference, ...] = (
    Reference(standard=Standard.OWASP_API_TOP10, id="API2:2023"),
    Reference(standard=Standard.ASVS, id="v5.0.0-6.3.8"),
    Reference(standard=Standard.ASVS, id="v5.0.0-6.3.1"),
    Reference(standard=Standard.CWE, id="CWE-204"),
    Reference(standard=Standard.CWE, id="CWE-208"),
    Reference(standard=Standard.NIST_SP, id="800-63B-4", section="3.2.2"),
    # SP 800-204 section 4.7 (MS-SS-11): a threshold of login attempts for an interval
    # from a given location (an address), the per-caller limit `repeated_attempts` measures.
    Reference(standard=Standard.NIST_SP, id="800-204", section="4.7"),
)


_ORACLE: tuple[OracleCase, ...] = (
    OracleCase(
        sub_test=_SUB_ENUMERATION,
        when="the masked bodies of the two cases differ, the same way on every reading",
        outcome=Outcome.VIOLATION,
        detail="EXISTENCE_DISCLOSED_BY_ANSWER",
        confidence=Confidence.CERTAIN,
    ),
    OracleCase(
        sub_test=_SUB_ENUMERATION,
        when="the same, one case answering `500` on every reading (a transient is possible)",
        outcome=Outcome.VIOLATION,
        detail="EXISTENCE_DISCLOSED_BY_ANSWER",
        confidence=Confidence.FIRM,
    ),
    OracleCase(
        sub_test=_SUB_ENUMERATION,
        when="the existing account's median is 3 times the other's, or every reading of it 40 ms "
        "slower than every other one (one median at least 5 ms)",
        outcome=Outcome.VIOLATION,
        detail="EXISTENCE_DISCLOSED_BY_TIMING",
        confidence=Confidence.FIRM,
    ),
    OracleCase(
        sub_test=_SUB_ENUMERATION,
        when="the bodies agree and the durations do not tell the accounts apart",
        outcome=Outcome.ENFORCED,
        detail="NO_DISCREPANCY",
    ),
    OracleCase(
        sub_test=_SUB_ENUMERATION,
        when="the bodies agree and both medians are under 5 ms",
        outcome=Outcome.ENFORCED,
        detail="TIMING_TOO_SMALL",
    ),
    OracleCase(
        sub_test=_SUB_ENUMERATION,
        when="the readings of one case do not agree, and the durations do not tell the accounts "
        "apart",
        outcome=Outcome.NOT_VERIFIABLE,
        detail="ANSWER_NOT_STABLE",
    ),
    OracleCase(
        sub_test=_SUB_ENUMERATION,
        when="the wrong password for the existing account got a `2xx`",
        outcome=Outcome.NOT_VERIFIABLE,
        detail="WRONG_PASSWORD_ACCEPTED",
    ),
    OracleCase(
        sub_test=_SUB_ATTEMPTS,
        when="a `429`, or the refusal status a rate limit of the login's routes states (APISIX's "
        "`503`) after other answers, within the attempts; a `429` counts only after an earlier "
        "login request of the test got another answer",
        outcome=Outcome.ENFORCED,
        detail="ATTEMPTS_LIMITED",
    ),
    OracleCase(
        sub_test=_SUB_ATTEMPTS,
        when="a `429` to the first login request of the test: the attempts did not trigger it "
        "(a budget earlier traffic filled answers it), so nothing is known of a limit on the "
        "login",
        outcome=Outcome.NOT_VERIFIABLE,
        detail="THROTTLED_BEFORE_ATTEMPTS",
    ),
    OracleCase(
        sub_test=_SUB_ATTEMPTS,
        when="three consecutive answers alike and unlike the normal one, by status or masked body",
        outcome=Outcome.ENFORCED,
        detail="ATTEMPTS_BLOCKED",
    ),
    OracleCase(
        sub_test=_SUB_ATTEMPTS,
        when="two answers in a row at least 3 times the baseline and at least 250 ms",
        outcome=Outcome.ENFORCED,
        detail="ATTEMPTS_SLOWED",
    ),
    OracleCase(
        sub_test=_SUB_ATTEMPTS,
        when="101 attempts answered as the first was, with no growing delay",
        outcome=Outcome.VIOLATION,
        detail="ATTEMPTS_NOT_LIMITED",
        confidence=Confidence.FIRM,
    ),
)


class Test17AuthenticationResistance(BaseTest):
    """
    Test 1.7 -- whether the login endpoint hides accounts and limits guessing.

    The oracle of each sub-test is in the module docstring and on the test
    page.
    """

    info = TestInfo(
        id="1.7",
        name="Authentication Endpoints Resist Guessing",
        priority=1,
        strategy=TestStrategy.GREY_BOX,
        cwe="CWE-307",
        references=_REFERENCES,
        tags=("authentication", "brute-force"),
        needs=(Need.USER_ACCOUNT,),
        optional_needs=(Need.GATEWAY,),
        effect=Effect.STRESSES_TARGET,
        sub_tests=(_SUB_ENUMERATION, _SUB_ATTEMPTS),
        oracle=_ORACLE,
        decisive_answers=(
            DecisiveAnswer(
                category=ResponseCategory.SERVER_ERROR,
                sub_tests=(_SUB_ENUMERATION,),
                reason=(
                    "a `500` on every reading for one account and on none for the other is a "
                    "status that tells them apart (ASVS v5.0.0-6.3.8 names response codes): "
                    "compared like any answer, FIRM."
                ),
            ),
            DecisiveAnswer(
                category=ResponseCategory.RATE_LIMITED,
                sub_tests=(_SUB_ATTEMPTS,),
                reason=(
                    "a `429` to repeated failed attempts is the limit this sub-test looks for "
                    "(`ATTEMPTS_LIMITED`)."
                ),
            ),
        ),
    )

    def execute(
        self,
        target: TargetContext,
        context: TestContext,
        client: SecurityClient,
        store: EvidenceStore,
    ) -> TestResult:
        """
        Compare two failed attempts, then go on failing against an account that cannot exist.

        Args:
            target:  The run's target (the login resource, the role's account).
            context: The run's context (unused: the test builds its own requests).
            client:  The run's HTTP client.
            store:   The test's evidence store.

        Returns:
            self._finish(), self._skip() when no login can be built, or
            self._error(exc).
        """
        del context
        try:
            self._answered = False
            login = _login_request(target)
            self._refusals = self._limit_refusals(target, store, login)
            if login is None:
                return self._skip(
                    "No login request to probe: credentials.login_resource is not configured, or "
                    "its create request authenticates with a credential rather than with an "
                    "account, so no failed attempt can be built. This test needs the way the "
                    "operator's own configuration logs in."
                )
            account = role_account(target, ROLE_USER_A)
            if account is None:
                return self._skip(
                    "Role user_a has no username and password in the configuration, so the "
                    "attempt for an account that exists cannot be made."
                )
            blocked = self._enumeration(client, store, login, account[0])
            # Unstable bodies or a wrong password accepted say nothing about a
            # limit per caller: the attempts still run, so the brute-force check
            # is not skipped on a noisy body.
            if blocked in (None, "ANSWER_NOT_STABLE", "WRONG_PASSWORD_ACCEPTED"):
                self._attempts(client, store, login, account[0])
            else:
                # The comparison could not be made, and its reason is the same
                # reason the attempts cannot be counted.
                self._record(_SUB_ATTEMPTS, Outcome.NOT_VERIFIABLE, blocked)
            return self._finish()
        except SecurityClientError as exc:
            return self._error(exc)

    def _limit_refusals(
        self, target: TargetContext, store: EvidenceStore, login: CreateRequest | None
    ) -> frozenset[int]:
        """
        The statuses the rate limits of the login's routes refuse with, besides 429.

        APISIX refuses with 503 unless told otherwise. Only the limits of the routes
        that may serve the login count (test 4.1's route matching), and a refusal is
        taken only after the attempts had another status; without a gateway, a
        login, or a readable route, only the 429 counts.
        """
        gateway = target.gateway
        if gateway is None:
            return frozenset()
        limits = gateway.rate_limits()
        self._record_gateway_concept(target, store, CONCEPT_RATE_LIMITS, limits)
        self._record_gateway_concept(target, store, CONCEPT_ROUTES, gateway.routes())
        if login is None:
            return frozenset()
        serving = limits_for_request(
            gateway, limits, target.endpoint_base_url(), login.path, login.method
        )
        if serving is None:
            return frozenset()
        return frozenset(
            limit.refusal_status
            for entry in serving
            for limit in entry.limits
            if limit.enabled and limit.refusal_status is not None and limit.refusal_status >= 400
        )

    # ------------------------------------------------------------------
    # Sub-test 1: does the answer say whether the account exists
    # ------------------------------------------------------------------

    def _enumeration(
        self,
        client: SecurityClient,
        store: EvidenceStore,
        login: CreateRequest,
        username: str,
    ) -> str | None:
        """
        Compare a failed attempt for a real account with one for an impossible account.

        Args:
            client:   The run's HTTP client.
            store:    The evidence store.
            login:    The login request as the configuration declares it.
            username: The operator's own account name.

        Returns:
            None, ANSWER_NOT_STABLE or WRONG_PASSWORD_ACCEPTED when the other
            sub-test can run (the comparison was made, or a 429 stopped it,
            which the other sub-test judges itself); any other reason is the
            reason it could not be, which that sub-test records as its own.
        """
        unknown = _impossible_account(username)
        known_records: list[EvidenceRecord] = []
        unknown_records: list[EvidenceRecord] = []
        for _ in range(_TIMING_READINGS):
            known_records.append(self._attempt(client, login, username, random_token()))
            unknown_records.append(self._attempt(client, login, unknown, random_token()))
        # Every reading is logged; a judged one replaces its step.
        for record in known_records + unknown_records:
            self._step(record)
        known, other = known_records[-1], unknown_records[-1]
        # Whether the target answered a login request with something other than a limit
        # or a failure that says nothing: a 429 afterwards is then its own doing.
        self._answered = any(
            category_of(r) not in UNINFORMATIVE_CATEGORIES
            for r in (*known_records, *unknown_records)
        )
        # Every reading, not only the last: a 429 on an earlier one would
        # otherwise read as an unstable answer.
        for record in (*known_records, *unknown_records):
            uninformative = self._uninformative(record, _SUB_ENUMERATION)
            if uninformative is not None:
                self._judge(record, store, _SUB_ENUMERATION, Outcome.NOT_VERIFIABLE, uninformative)
                # A 429 says nothing about which accounts exist (readings
                # throttled alike are not answers that agree, so not ENFORCED);
                # it is the other sub-test's verdict, which still runs.
                if uninformative == ResponseCategory.RATE_LIMITED.value:
                    return None
                return uninformative
        if category_of(known) == ResponseCategory.SERVED:
            self._judge(
                record=known,
                store=store,
                sub_test=_SUB_ENUMERATION,
                outcome=Outcome.NOT_VERIFIABLE,
                detail="WRONG_PASSWORD_ACCEPTED",
            )
            return "WRONG_PASSWORD_ACCEPTED"
        # Both names masked in both bodies: masking each body with its own name
        # only would make "Invalid user or password" differ for an account
        # named "user" (a false CERTAIN).
        names = (username, unknown)
        known_shapes = {_answer(r, names) for r in known_records}
        other_shapes = {_answer(r, names) for r in unknown_records}
        if len(known_shapes) != 1 or len(other_shapes) != 1:
            # The same request twice gets two different answers: something in
            # the body changes by itself (a request id, a timestamp), so a
            # difference between the two bodies would prove nothing. The
            # durations do not depend on the body: they are still compared.
            if not self._timing(store, known_records, unknown_records, known, other):
                self._judge(
                    known, store, _SUB_ENUMERATION, Outcome.NOT_VERIFIABLE, "ANSWER_NOT_STABLE"
                )
            return "ANSWER_NOT_STABLE"
        # The bodies and the durations are two channels, judged one after the
        # other: an answer that differs does not end the test, because a login
        # that is fixed to answer alike can still take longer for an account that
        # exists. "No discrepancy" is said only when the bodies agree.
        bodies_differ = known_shapes != other_shapes
        server_error = ResponseCategory.SERVER_ERROR in {category_of(known), category_of(other)}
        if bodies_differ:
            # The finding cites the other account's answer as its support (rule 6):
            # it must be in evidence.json, which keeps only judged or pinned records.
            store.pin_evidence(other)
            self._judge(
                known,
                store,
                _SUB_ENUMERATION,
                Outcome.VIOLATION,
                "EXISTENCE_DISCLOSED_BY_ANSWER",
                Finding(
                    title="The login answer says whether the account exists",
                    detail=(
                        "A failed attempt for the account that exists was answered "
                        f"HTTP {known.response_status_code} and one for an account that cannot "
                        f"exist HTTP {other.response_status_code}, with a body that differs even "
                        "once the submitted name is masked, the same way on each "
                        f"of {_TIMING_READINGS} readings. Anyone can therefore sort a list of "
                        "addresses into registered and not, and spend their guessing only on the "
                        "registered ones. Answer the same way in both cases."
                    ),
                    supporting_refs=[other.record_id],
                    # A server error on one side may be a transient: FIRM.
                    confidence=Confidence.FIRM if server_error else Confidence.CERTAIN,
                    references=[
                        Reference(standard=Standard.CWE, id="CWE-204"),
                        Reference(standard=Standard.ASVS, id="v5.0.0-6.3.8"),
                    ],
                ),
            )
        known_ms = statistics.median(_durations(known_records))
        other_ms = statistics.median(_durations(unknown_records))
        if max(known_ms, other_ms) < _TIMING_FLOOR_MS:
            # The durations are too small to compare: the verdict rests on the
            # bodies alone, enforced only when they agree.
            if not bodies_differ:
                self._judge(known, store, _SUB_ENUMERATION, Outcome.ENFORCED, "TIMING_TOO_SMALL")
            return None
        if self._timing(store, known_records, unknown_records, known, other):
            return None
        if not bodies_differ:
            self._judge(known, store, _SUB_ENUMERATION, Outcome.ENFORCED, "NO_DISCREPANCY")
        return None

    def _timing(
        self,
        store: EvidenceStore,
        known_records: list[EvidenceRecord],
        unknown_records: list[EvidenceRecord],
        known: EvidenceRecord,
        other: EvidenceRecord,
    ) -> bool:
        """
        Judge the durations of the two cases; True when they tell the accounts apart.

        A difference is a median at least _TIMING_FACTOR times the other's, or
        every reading for the existing account slower than every other one by
        _TIMING_GAP_MS.
        """
        known_ms = statistics.median(_durations(known_records))
        other_ms = statistics.median(_durations(unknown_records))
        if max(known_ms, other_ms) < _TIMING_FLOOR_MS:
            return False
        gap = min(_durations(known_records)) - max(_durations(unknown_records))
        if known_ms >= other_ms * _TIMING_FACTOR or gap >= _TIMING_GAP_MS:
            store.pin_evidence(other)  # cited as support, as above
            self._judge(
                known,
                store,
                _SUB_ENUMERATION,
                Outcome.VIOLATION,
                "EXISTENCE_DISCLOSED_BY_TIMING",
                Finding(
                    title="The login takes longer for an account that exists",
                    detail=(
                        "The failed attempt for the account that exists took a median of "
                        f"{known_ms:.0f} ms against {other_ms:.0f} ms for an account that cannot "
                        f"exist, over {_TIMING_READINGS} readings each. The password is only "
                        "verified when there is one to verify, and verifying it is slow by "
                        "design, so the "
                        "duration tells a caller which accounts are registered (this assumes the "
                        f"gap is systematic and not the jitter of the network over "
                        f"{_TIMING_READINGS} readings). Verify a dummy "
                        "hash when the account does not exist, so that both answers cost the "
                        "same."
                    ),
                    supporting_refs=[other.record_id],
                    confidence=Confidence.FIRM,
                    # One stated assumption: the gap is systematic, not the jitter of a
                    # network over a few readings.
                    references=[
                        Reference(standard=Standard.CWE, id="CWE-208"),
                        Reference(standard=Standard.ASVS, id="v5.0.0-6.3.8"),
                    ],
                ),
            )
            return True
        return False

    # ------------------------------------------------------------------
    # Sub-test 2: does guessing get any harder
    # ------------------------------------------------------------------

    def _attempts(
        self,
        client: SecurityClient,
        store: EvidenceStore,
        login: CreateRequest,
        username: str,
    ) -> None:
        """
        Fail repeatedly against an account that cannot exist, up to the standard's limit.

        Args:
            client:   The run's HTTP client.
            store:    The evidence store.
            login:    The login request as the configuration declares it.
            username: The operator's account, for the shape of the impossible one.
        """
        unknown = _impossible_account(username)
        first: EvidenceRecord | None = None
        last: EvidenceRecord | None = None
        durations: list[float] = []
        baseline: float | None = None
        slow_in_a_row = 0
        blocks = _BlockWatch()
        for attempt in range(1, _MAX_ATTEMPTS + 1):
            password = random_token()
            record = self._attempt(client, login, unknown, password)
            if first is None:
                first = record
            last = record
            category = category_of(record)
            limited_here = (
                record.response_status_code in self._refusals
                and first is not record
                and first.response_status_code != record.response_status_code
            )
            if category == ResponseCategory.RATE_LIMITED and not self._answered:
                # The first answer of the test is a 429: the attempts did not trigger it,
                # and a budget that earlier traffic filled answers the same.
                self._judge(
                    record,
                    store,
                    _SUB_ATTEMPTS,
                    Outcome.NOT_VERIFIABLE,
                    "THROTTLED_BEFORE_ATTEMPTS",
                )
                return
            if category not in UNINFORMATIVE_CATEGORIES:
                self._answered = True
            if category == ResponseCategory.RATE_LIMITED or limited_here:
                self._judge(
                    record,
                    store,
                    _SUB_ATTEMPTS,
                    Outcome.ENFORCED,
                    "ATTEMPTS_LIMITED",
                )
                log.info("test_1_7_rate_limited", attempt=attempt)
                return
            uninformative = self._uninformative(record, _SUB_ATTEMPTS)
            if uninformative is not None:
                self._judge(record, store, _SUB_ATTEMPTS, Outcome.NOT_VERIFIABLE, uninformative)
                return
            # Every attempt is logged; a judged one replaces its step.
            self._step(record)
            if blocks.blocked(_answer(record, (unknown,), password)):
                self._judge(record, store, _SUB_ATTEMPTS, Outcome.ENFORCED, "ATTEMPTS_BLOCKED")
                log.info("test_1_7_blocked", attempt=attempt, status=record.response_status_code)
                return
            durations.append(record.elapsed_ms or 0.0)
            if attempt == _BASELINE_ATTEMPTS:
                baseline = statistics.median(durations)
            if baseline is not None and _is_slow(record, baseline):
                slow_in_a_row += 1
                if slow_in_a_row >= _SLOW_CONFIRMATIONS:
                    self._judge(record, store, _SUB_ATTEMPTS, Outcome.ENFORCED, "ATTEMPTS_SLOWED")
                    log.info(
                        "test_1_7_slowed",
                        attempt=attempt,
                        baseline_ms=round(baseline, 2),
                        elapsed_ms=record.elapsed_ms,
                    )
                    return
            else:
                slow_in_a_row = 0
        assert first is not None and last is not None  # noqa: S101 -- the loop always runs
        # The proof is the last attempt, still answered as the first was; the first
        # is cited as the answer it is compared with.
        store.pin_evidence(first)
        self._judge(
            last,
            store,
            _SUB_ATTEMPTS,
            Outcome.VIOLATION,
            "ATTEMPTS_NOT_LIMITED",
            Finding(
                title="Failed authentication attempts are not limited",
                detail=(
                    f"{_MAX_ATTEMPTS} consecutive failed attempts were answered as the first was "
                    "and as quickly: no 429, no growing delay, no lasting change of the answer "
                    "(a block, a lockout). The attempts were made against an account that "
                    "cannot exist, so what is missing is a limit per caller: trying passwords "
                    "across many accounts (credential stuffing, password spraying) costs an "
                    "attacker nothing (OWASP ASVS v5.0.0-6.3.1). The bound is one past the "
                    "100 consecutive failures NIST SP 800-63B-4 section 3.2.2 allows on a "
                    "single account; whether one account is locked out, which is what NIST "
                    "requires, was not probed, because doing so would lock a real account."
                ),
                supporting_refs=[first.record_id],
                confidence=Confidence.FIRM,
                # Its own references, not the test's: the enumeration's CWE-204
                # and CWE-208 do not apply, CWE-307 does.
                references=[
                    Reference(standard=Standard.OWASP_API_TOP10, id="API2:2023"),
                    Reference(standard=Standard.CWE, id="CWE-307"),
                    Reference(standard=Standard.ASVS, id="v5.0.0-6.3.1"),
                    Reference(standard=Standard.NIST_SP, id="800-63B-4", section="3.2.2"),
                    Reference(standard=Standard.NIST_SP, id="800-204", section="4.7"),
                ],
            ),
        )

    # ------------------------------------------------------------------
    # One attempt
    # ------------------------------------------------------------------

    def _attempt(
        self,
        client: SecurityClient,
        login: CreateRequest,
        username: str,
        password: str,
    ) -> EvidenceRecord:
        """
        Send the configured login request with values of this test's own.

        Args:
            client:   The run's HTTP client.
            login:    The login request as the configuration declares it.
            username: The account name to send.
            password: The password to send (always a wrong one).

        Returns:
            The record of the answer, or of the transport failure.

        Raises:
            SecurityClientError: A failure with no record at all.
        """
        values = {
            PLACEHOLDER_USERNAME: username,
            PLACEHOLDER_PASSWORD: password,
            PLACEHOLDER_RANDOM: random_token(),
        }
        headers: dict[str, str] = {}
        if login.auth is ResourceAuth.BASIC:
            encoded = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
            headers[_AUTHORIZATION_HEADER] = _BASIC_PREFIX + encoded
        try:
            _response, record = client.request(
                login.method,
                str(render(login.path, values)),
                test_id=self.info.id,
                headers=headers or None,
                json=render(login.json_body(), values),
            )
        except SecurityClientError as exc:
            if exc.record is None:
                raise
            return exc.record
        return record


def _impossible_account(username: str) -> str:
    """
    A name of the same shape as the operator's account that cannot exist.

    The shape matters: a target that validates the form of an account name
    would answer a differently shaped name because of its form, not because the
    account is unknown, and the comparison would report a disclosure that is
    not one. An address keeps its domain and changes only the part before the
    `@`, so that a target accepting only its own domain is not refused for
    that reason either. The labs use both shapes, `user-a`
    on Forgejo and an address on crAPI.

    Args:
        username: The operator's own account name.

    Returns:
        A name of the same shape, with random characters no account can hold.
    """
    token = random_token()
    local, at, domain = username.partition("@")
    if at and domain:
        return f"{token}{at}{domain}"
    return token


def _login_request(target: TargetContext) -> CreateRequest | None:
    """
    The login request of the configuration, when a failed attempt can be built from it.

    Args:
        target: The run's target (credentials, resources).

    Returns:
        The create request of the login resource, or None when there is none or
        it authenticates with a credential instead of an account.
    """
    name = target.credentials.login_resource
    if name is None:
        return None
    resource = target.resources.get(name)
    if resource is None:
        return None
    if resource.create.auth is ResourceAuth.CREDENTIAL:
        return None
    return resource.create


class _BlockWatch:
    """
    Whether the answers to repeated failures turned into a block (_BLOCK_CONFIRMATIONS).

    Status and masked body are watched separately: a target whose body is noisy
    can still show its block in the status (401 then 423), and one that keeps
    its status shows it in the body (401 "invalid" then 401 "too many
    attempts").
    """

    def __init__(self) -> None:
        """Start with no answer seen."""
        self._status = _Watch()
        self._body = _Watch()

    def blocked(self, shape: tuple[int | None, str]) -> bool:
        """
        Add one answer; whether the last answers are a lasting change.

        Args:
            shape: The answer as _answer returns it (status, masked body).

        Returns:
            True when the status or the body changed and stayed changed.
        """
        status_changed = self._status.changed(shape[0])
        body_changed = self._body.changed(shape)
        return status_changed or body_changed


class _Watch:
    """
    One watched value: its reference, then the run of agreeing answers that differ.

    The reference is the first value two consecutive answers agree on, so that
    a first answer that is unlike every other is not taken for the normal one;
    a value that never repeats (noise) never sets a reference nor a run.
    """

    def __init__(self) -> None:
        """Start with no value seen."""
        self._reference: object | None = None
        self._last: object | None = None
        self._seen = False
        self._run = 0

    def changed(self, value: object) -> bool:
        """
        Add one value; whether _BLOCK_CONFIRMATIONS consecutive values agree and differ.

        Args:
            value: The status, or the whole (status, masked body).

        Returns:
            True when the run of agreeing values unlike the reference is long
            enough.
        """
        same_as_last = self._seen and value == self._last
        if self._reference is None:
            if same_as_last:
                self._reference = value
        elif value == self._reference:
            self._run = 0
        else:
            self._run = self._run + 1 if same_as_last and self._run > 0 else 1
        self._last, self._seen = value, True
        return self._run >= _BLOCK_CONFIRMATIONS


def _answer(
    record: EvidenceRecord, submitted: tuple[str, ...], password: str | None = None
) -> tuple[int | None, str]:
    """
    What an answer says, for the comparison of the two cases.

    The status and the body, with the submitted account name masked and every
    run of digits collapsed, so that a body echoing what was sent or carrying a
    length or a count does not look like a disclosure. The shared fingerprint
    is not used here: for a JSON body it keeps the keys and not their values,
    and the disclosure is in a value.

    Args:
        record:    The answer.
        submitted: The account names of the comparison, every one masked
                   (longest first) whichever was sent.
        password:  The password that was sent, to mask (it changes on every
                   repeated attempt).

    Returns:
        (status, the masked body).
    """
    body = record.response_body or ""
    if password:
        body = body.replace(password, _MASK)
    names = {name for item in submitted for name in (item, item.split("@", 1)[0]) if name}
    for name in sorted(names, key=len, reverse=True):
        body = body.replace(name, _MASK)
    body = _DIGITS.sub("0", body)
    return record.response_status_code, " ".join(body.split())


def _durations(records: list[EvidenceRecord]) -> list[float]:
    """
    The durations of a set of answers, in milliseconds.

    Args:
        records: The records.

    Returns:
        One duration per record that has one; zero for a record without.
    """
    return [record.elapsed_ms or 0.0 for record in records]


def _is_slow(record: EvidenceRecord, baseline: float) -> bool:
    """
    Whether one answer is slow enough to be a deliberate delay.

    A verifier may answer a repeated failure more and more slowly instead of
    refusing it outright, which is a limit just as much as a 429. To tell that
    from the ordinary variation of a fast target, the answer has to be both a
    factor above the baseline and slow in absolute terms.

    Args:
        record:   The answer.
        baseline: The median of the first answers, in milliseconds.

    Returns:
        True when both conditions hold.
    """
    if record.elapsed_ms is None:
        return False
    return record.elapsed_ms >= max(baseline * _TIMING_FACTOR, _SLOWDOWN_FLOOR_MS)
