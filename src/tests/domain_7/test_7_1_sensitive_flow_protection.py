"""
src/tests/domain_7/test_7_1_sensitive_flow_protection.py

Test 7.1: guarantee "a sensitive business flow resists automated abuse" (OWASP
API6:2023).

A burst of identical submissions of the configured flow (an OTP request, a
coupon, a sign-up) looks for an anti-automation control: a throttle (`429`) or a
human-verification challenge (a CAPTCHA in the body, or the challenge header of
AWS WAF or Cloudflare). Its oracle: info.oracle, generated on the test page.
Infrastructure rate limiting is 4.1, login brute force 1.7 (rule 10).

BLACK_BOX by default (a role when the flow is configured with one),
CHANGES_DATA: the burst submits the real flow.

Dependency rule: imports from stdlib, structlog, pydantic and src.core, plus
src.tests.base and src.tests.helpers.
"""

from __future__ import annotations

from typing import Annotated

import structlog
from pydantic import BaseModel, ConfigDict, Field

from src.core.assessment_test import NEEDED_TO_RUN, category_of
from src.core.client import SecurityClient
from src.core.context import TargetContext, TestContext
from src.core.evidence import EvidenceStore
from src.core.exceptions import AuthenticationSetupError, SecurityClientError
from src.core.gateway.base import CONCEPT_RATE_LIMITS, CONCEPT_ROUTES
from src.core.left_on_target import record_accepted_write
from src.core.models import (
    Confidence,
    EvidenceRecord,
    Finding,
    Outcome,
    Reference,
    ResponseCategory,
    Standard,
    TestResult,
    TestStrategy,
)
from src.core.response_category import UNINFORMATIVE_CATEGORIES
from src.core.test_metadata import DecisiveAnswer, Effect, Need, OracleCase, TestInfo
from src.tests.base import BaseTest
from src.tests.helpers.auth import acquire_tokens, auth_parts
from src.tests.helpers.route_limits import limits_for_request

log: structlog.BoundLogger = structlog.get_logger(__name__)

_SUB: str = "anti_automation_present"
# Why an accepted submission stays: it had the flow's effect (an object, a
# message sent), which the test does not undo.
_WHY_FLOW_EFFECT: str = "an accepted submission of the flow, whose effect the test does not undo"

# A 4xx whose body carries one of these is a human-verification challenge, an
# anti-automation control even when it is not a 429.
_CHALLENGE_KEYWORDS: tuple[str, ...] = (
    "captcha",
    "recaptcha",
    "hcaptcha",
    "turnstile",
    "human verification",
    "are you human",
    "bot detected",
)
# Words a challenge uses, but an ordinary refusal too ("invalid code_challenge",
# "too many recipients"): they count only after a submission was served (from
# the first, an ordinary refusal would read as a control).
_WEAK_CHALLENGE_KEYWORDS: tuple[str, ...] = ("challenge", "too many", "slow down")
# A WAF's challenge, on any status (a 2xx included): AWS WAF answers 202 or 405
# with `x-amzn-waf-action: challenge|captcha`, Cloudflare sets `cf-mitigated:
# challenge` (their documentation).
_WAF_CHALLENGE_HEADERS: dict[str, frozenset[str]] = {
    "x-amzn-waf-action": frozenset({"challenge", "captcha"}),
    "cf-mitigated": frozenset({"challenge"}),
}

# Status codes a challenge may use (besides 429, handled as RATE_LIMITED).
_CHALLENGE_STATUS: frozenset[int] = frozenset({400, 401, 403, 409, 422})

_ENFORCED_THROTTLE: str = "ANTI_AUTOMATION_THROTTLE"
_ENFORCED_CHALLENGE: str = "ANTI_AUTOMATION_CHALLENGE"
_FLOW_REFUSED: str = "FLOW_NOT_ACCEPTED"
_REFUSED_AFTER_SERVED: str = "REFUSED_AFTER_SERVED"
# A `429` before the flow answered in any other way: the burst did not trigger the
# limit, so whose budget it was is not known (earlier traffic may have filled it).
_THROTTLED_FIRST: str = "THROTTLED_BEFORE_FLOW"
# Answers that say nothing, three in a row end the burst's usefulness; a single one
# between answers that say something is tolerated (the rule of test 4.1).
_SPOIL_RUN: int = 3


class Test71SensitiveFlow(BaseModel):
    """A sensitive business flow to drive repeatedly (config, no default)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    path: str = Field(min_length=1, description="Path of the sensitive flow.")
    method: str = Field(default="POST", description="HTTP method of the flow (default POST).")
    body: dict[str, object] | None = Field(
        default=None, description="JSON body submitted on every request (optional)."
    )
    role: str | None = Field(
        default=None,
        min_length=1,
        description=(
            "Role whose credential drives the flow. Omit for an anonymous flow (sign-up, OTP "
            "request, password reset), the common case."
        ),
    )


class Test71Params(BaseModel):
    """Parameters of test 7.1."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    sensitive_flow: Test71SensitiveFlow | None = Field(
        default=None,
        json_schema_extra=NEEDED_TO_RUN,
        examples=[
            {
                "path": "/api/v1/auth/password-reset",
                "method": "POST",
                "body": {"email": "user@example.com"},
                "role": "user_a",
            }
        ],
        description=(
            "The sensitive business flow to probe for an anti-automation control (a CAPTCHA, a "
            "human-verification challenge, an aggressive throttle). No default: unset, the engine "
            "records the test as SKIP before it runs."
        ),
    )
    burst_size: Annotated[int, Field(ge=2)] = Field(
        default=12,
        description=(
            "How many identical submissions the burst sends before concluding there is no "
            "anti-automation control. Kept small: the burst drives the real flow."
        ),
    )


_ORACLE: tuple[OracleCase, ...] = (
    OracleCase(
        when="a `429` after an earlier submission got another answer, or, after a submission "
        "that was served, the refusal status of a rate limit the gateway states for the flow's "
        "route (APISIX's `503` by default)",
        outcome=Outcome.ENFORCED,
        detail=_ENFORCED_THROTTLE,
    ),
    OracleCase(
        when="a `429` to the first submission: the burst did not trigger the limit (a budget "
        "earlier traffic filled answers it), so nothing is known of a throttle on the flow",
        outcome=Outcome.NOT_VERIFIABLE,
        detail=_THROTTLED_FIRST,
    ),
    OracleCase(
        when="a challenge: a WAF's challenge header on any answer, or a `400`, `401`, `403`, "
        "`409`, `422` asking for a CAPTCHA (words such as `challenge` or `too many` only after "
        "a submission was served)",
        outcome=Outcome.ENFORCED,
        detail=_ENFORCED_CHALLENGE,
    ),
    OracleCase(
        when="every submission of the burst that said something answered `2xx`, no throttle and no "
        "challenge: "
        "accepted, which does not show that none was throttled silently",
        outcome=Outcome.VIOLATION,
        detail="NO_ANTI_AUTOMATION",
        confidence=Confidence.FIRM,
    ),
    OracleCase(
        when="the first submission was refused without a challenge: the burst did not "
        "exercise the flow",
        outcome=Outcome.NOT_VERIFIABLE,
        detail=_FLOW_REFUSED,
    ),
    OracleCase(
        when="served, then refused without a `429` or a challenge: an unrecognised throttle or "
        "a business refusal",
        outcome=Outcome.NOT_VERIFIABLE,
        detail=_REFUSED_AFTER_SERVED,
    ),
)


class Test71SensitiveFlowProtection(BaseTest[Test71Params]):
    """Test 7.1 -- whether a sensitive business flow resists automated abuse."""

    # The refusal statuses of the gateway's rate limits for the flow, set in execute().
    _refusals: frozenset[int] = frozenset()

    info = TestInfo(
        id="7.1",
        name="Sensitive Business Flow Protection",
        priority=1,
        strategy=TestStrategy.BLACK_BOX,
        cwe="CWE-799",
        references=(
            Reference(standard=Standard.OWASP_API_TOP10, id="API6:2023"),
            # ASVS v5.0.0: 2.4.1 (anti-automation
            # defences against rapid repetition of security-sensitive functions).
            Reference(standard=Standard.ASVS, id="v5.0.0-2.4.1"),
        ),
        tags=("business-logic", "anti-automation"),
        effect=Effect.CHANGES_DATA,
        optional_needs=(Need.GATEWAY,),
        sub_tests=(_SUB,),
        oracle=_ORACLE,
        decisive_answers=(
            DecisiveAnswer(
                category=ResponseCategory.RATE_LIMITED,
                reason=(
                    "a `429` is the anti-automation throttle this test looks for "
                    "(`ANTI_AUTOMATION_THROTTLE`)."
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
        Burst the configured sensitive flow and look for an anti-automation control.

        Args:
            target:  The run's target.
            context: Carries the acquired tokens (when a role is configured).
            client:  The run's HTTP client.
            store:   The test's evidence store.

        Returns:
            self._finish(), self._skip(...), or self._error(exc).
        """
        try:
            flow = self.params(target).sensitive_flow
            if flow is None:  # NEEDED_TO_RUN; the engine normally SKIPs first.
                return self._skip("No sensitive_flow configured for test 7.1.")
            headers, params = self._auth(target, context, client, flow.role)
            self._refusals = self._refusal_statuses(target, store, flow)
            self._probe(
                client, context, store, flow, self.params(target).burst_size, (headers, params)
            )
            return self._finish(message=f"{flow.method} {flow.path}.")
        except AuthenticationSetupError as exc:
            return self._error(exc)
        except Exception as exc:  # noqa: BLE001 -- top-level guard (BaseTest contract)
            log.exception("test_7_1_unexpected_error", error=str(exc))
            return self._error(exc)

    def _refusal_statuses(
        self, target: TargetContext, store: EvidenceStore, flow: Test71SensitiveFlow
    ) -> frozenset[int]:
        """
        The statuses the gateway's rate limits refuse the flow with, besides 429.

        APISIX refuses with `503` unless told otherwise. Only the limits of the routes
        that may serve the flow count (test 4.1's route matching); without a gateway
        or when its limits cannot be read, only the `429` counts.
        """
        gateway = target.gateway
        if gateway is None:
            return frozenset()
        limits = gateway.rate_limits()
        self._record_gateway_concept(target, store, CONCEPT_RATE_LIMITS, limits)
        self._record_gateway_concept(target, store, CONCEPT_ROUTES, gateway.routes())
        serving = limits_for_request(
            gateway, limits, target.endpoint_base_url(), flow.path, flow.method
        )
        if serving is None:
            return frozenset()
        return frozenset(
            limit.refusal_status
            for entry in serving
            for limit in entry.limits
            if limit.enabled and limit.refusal_status is not None and limit.refusal_status >= 400
        )

    def _auth(
        self,
        target: TargetContext,
        context: TestContext,
        client: SecurityClient,
        role: str | None,
    ) -> tuple[dict[str, str], dict[str, str]]:
        """The credential headers and params for the configured role, or empty for anonymous."""
        if role is None:
            return {}, {}
        acquire_tokens(target, context, client, required_roles=frozenset({role}))
        parts = auth_parts(target, context, role)
        return dict(parts.headers), dict(parts.params)

    def _probe(  # noqa: PLR0913 -- the burst needs all of it
        self,
        client: SecurityClient,
        context: TestContext,
        store: EvidenceStore,
        flow: Test71SensitiveFlow,
        burst_size: int,
        auth: tuple[dict[str, str], dict[str, str]],
    ) -> None:
        """
        Send the burst: ENFORCED at the first control, else VIOLATION only if every
        submission was accepted.

        Each accepted submission has the flow's effect, which the test does not
        undo: it is registered as left on the target (rule 7).

        A burst the flow refused (a 401, a 404, a validation error without a
        challenge) did not exercise the flow, and one the target could not serve
        (unavailable, a server error, no answer) proves nothing about a control:
        both are NOT_VERIFIABLE, never "all accepted".
        """
        headers, params = auth
        records: list[EvidenceRecord] = []
        served = False
        for sent in range(1, burst_size + 1):
            record = self._send(client, flow, headers, params)
            if record is None:
                continue
            records.append(record)
            self._step(record)  # every submission is logged; a judged one replaces its step
            record_accepted_write(context, self.info.id, record, _WHY_FLOW_EFFECT)
            if category_of(record) == ResponseCategory.RATE_LIMITED and not any(
                category_of(r) not in UNINFORMATIVE_CATEGORIES for r in records[:-1]
            ):
                # The first answer that says anything is a 429: the burst did not
                # trigger it, and a budget earlier traffic filled answers the same.
                self._judge(record, store, _SUB, Outcome.NOT_VERIFIABLE, _THROTTLED_FIRST)
                return
            detail = self._control(record, served_before=served)
            served = served or category_of(record) == ResponseCategory.SERVED
            if detail is not None:
                self._judge(record, store, _SUB, Outcome.ENFORCED, detail)
                log.info("test_7_1_control_seen", path=flow.path, after=sent, detail=detail)
                return
        if not records:
            # No submission got even a record of its failure.
            self._record(_SUB, Outcome.NOT_VERIFIABLE, "NO_RESPONSE")
            return
        # Unavailable, failing or silent: the flow could not be exercised. A single
        # such answer between answers that say something is tolerated (a transient
        # 502); three in a row, or no answer that says anything, is not.
        reasons = [self._uninformative(record, _SUB) for record in records]
        run = longest = 0
        for reason in reasons:
            run = run + 1 if reason is not None else 0
            longest = max(longest, run)
        if longest >= _SPOIL_RUN or all(reason is not None for reason in reasons):
            first = next(i for i, reason in enumerate(reasons) if reason is not None)
            self._judge(records[first], store, _SUB, Outcome.NOT_VERIFIABLE, str(reasons[first]))
            return
        records = [r for r, reason in zip(records, reasons, strict=True) if reason is None]
        refused = next((r for r in records if category_of(r) != ResponseCategory.SERVED), None)
        if refused is not None:
            # Refused from the first submission: the flow was never exercised. Served,
            # then refused: perhaps a throttle this test does not recognise (no 429,
            # no challenge words), perhaps a business refusal (a duplicate); which
            # one cannot be told.
            first_served = category_of(records[0]) == ResponseCategory.SERVED
            detail = _REFUSED_AFTER_SERVED if first_served else _FLOW_REFUSED
            self._judge(refused, store, _SUB, Outcome.NOT_VERIFIABLE, detail)
            return
        last = records[-1]
        finding = Finding(
            title=f"No anti-automation control on {flow.method} {flow.path}",
            detail=(
                f"{burst_size} identical submissions of the sensitive flow {flow.method} "
                f"{flow.path} were sent and every one that answered with something was accepted "
                "(2xx), with no throttle (429) and no "
                "human-verification challenge. An acceptance is not proof the flow ran each time "
                "(a flow may answer 200 and drop the request silently): confirm on the target. A "
                "script can drive this high-value flow at machine speed, enabling "
                "abuse such as mass sign-up, OTP flooding, or coupon draining (OWASP API6:2023, "
                "ASVS v5.0.0-2.4.1). Add a CAPTCHA or an anti-automation throttle to the flow."
            ),
            confidence=Confidence.FIRM,
        )
        self._judge(last, store, _SUB, Outcome.VIOLATION, "NO_ANTI_AUTOMATION", finding)

    def _control(self, record: EvidenceRecord, *, served_before: bool) -> str | None:
        """The anti-automation detail if this response is a control, else None."""
        if category_of(record) == ResponseCategory.RATE_LIMITED:
            return _ENFORCED_THROTTLE
        headers = {k.lower(): v.strip().lower() for k, v in record.response_headers.items()}
        if any(headers.get(name) in values for name, values in _WAF_CHALLENGE_HEADERS.items()):
            return _ENFORCED_CHALLENGE
        status = record.response_status_code
        if served_before and status in self._refusals:
            # The status a rate limit of the gateway refuses with (APISIX's 503), after
            # the flow was served: the limit's refusal, not a backend going down.
            return _ENFORCED_THROTTLE
        if status in _CHALLENGE_STATUS and _is_challenge(record, weak=served_before):
            return _ENFORCED_CHALLENGE
        return None

    def _send(
        self,
        client: SecurityClient,
        flow: Test71SensitiveFlow,
        headers: dict[str, str],
        params: dict[str, str],
    ) -> EvidenceRecord | None:
        """One submission of the flow; its record, or None on a transport failure."""
        try:
            _response, record = client.request(
                flow.method.upper(),
                flow.path,
                test_id=self.info.id,
                headers=headers or None,
                params=params or None,
                json=flow.body,
            )
        except SecurityClientError as exc:
            return exc.record
        return record


def _is_challenge(record: EvidenceRecord, *, weak: bool) -> bool:
    """True when the body reads like a challenge (the weak words too, when `weak`)."""
    body = (record.response_body or "").lower()
    keywords = _CHALLENGE_KEYWORDS + (_WEAK_CHALLENGE_KEYWORDS if weak else ())
    return any(keyword in body for keyword in keywords)
