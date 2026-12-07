"""
src/tests/domain_7/test_7_3_race_conditions.py

Test 7.3: guarantee "a once-only operation is safe under concurrency" (CWE-362,
TOCTOU race conditions).

An operation that must take effect at most once (redeem a single-use coupon,
submit one order, apply a referral, withdraw a balance) must serialize
concurrent attempts: a check-then-act that is not atomic lets several
simultaneous requests all pass the check and all act (a TOCTOU race), so the
one-only effect happens several times. The test fires N identical requests at
the configured operation at the same instant (native threads) and counts how
many succeeded.

    concurrent_requests_safe  at most `max_successful` of the N concurrent
                              requests succeed (2xx) -> ENFORCED; more than that
                              -> VIOLATION / RACE_DOUBLE_EFFECT; none succeed ->
                              NOT_VERIFIABLE / OPERATION_FAILED (the operation
                              did not run, so concurrency says nothing).

Configure `race_operation` only for an operation whose success must be bounded
(by default: once). A plain create that legitimately makes N objects from N
requests is not a race and must not be configured here.

GREY_BOX (the operation usually needs a credential), effect STRESSES_TARGET (a
concurrent burst; runs with the other stress tests, after the read-only and
data-changing ones, rule 7) and it changes data on the
target (announce it on a shared target).

Dependency rule: imports from stdlib, structlog, pydantic and src.core, plus
src.tests.base and src.tests.helpers.
"""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from typing import Annotated

import structlog
from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, model_validator

from src.core.assessment_test import (
    NEEDED_TO_RUN,
    PARAMS_CONTEXT_RESOURCES,
    REFERS_TO_RESOURCE,
    category_of,
)
from src.core.client import SecurityClient
from src.core.context import TargetContext, TestContext
from src.core.evidence import EvidenceStore
from src.core.exceptions import AuthenticationSetupError, SecurityClientError
from src.core.left_on_target import record_accepted_write
from src.core.models import (
    PLACEHOLDER_RANDOM,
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
from src.core.templating import names_in, placeholder_names, render, unquoted_placeholders
from src.core.test_metadata import Effect, Need, OracleCase, TestInfo
from src.tests.base import BaseTest
from src.tests.helpers.auth import acquire_tokens, auth_parts
from src.tests.helpers.resources import ResourceSetupError, create_resource

log: structlog.BoundLogger = structlog.get_logger(__name__)

# How long the burst's threads wait for each other before sending anyway.
_BARRIER_TIMEOUT_SECONDS: float = 10.0

_SUB: str = "concurrent_requests_safe"
# Why an accepted request of the burst stays: it had the operation's effect.
_WHY_OPERATION_EFFECT: str = "an accepted request of the burst, whose effect the test does not undo"

_RACE: str = "RACE_DOUBLE_EFFECT"
# One more identical request, sent alone after the burst, accepted too: the
# operation is not once-only even one request at a time.
_NOT_ONCE_ONLY: str = "NOT_ONCE_ONLY"
# No accepted request was in flight together with a refused one.
_NOT_CONCURRENT: str = "BURST_NOT_CONCURRENT"
_SERIALIZED: str = "CONCURRENCY_SERIALIZED"
_WHY_CONTROL_EFFECT: str = (
    "the request sent alone after the burst, whose effect the test does not undo"
)
_OPERATION_FAILED: str = "OPERATION_FAILED"
_NOT_CREATED: str = "OBJECT_NOT_CREATED"

_ORACLE: tuple[OracleCase, ...] = (
    OracleCase(
        when="at most `max_successful` of the concurrent requests were accepted (`2xx`), the "
        "others refused with an answer that says something, and an accepted request was in "
        "flight together with a refused one (their times overlap)",
        outcome=Outcome.ENFORCED,
        detail=_SERIALIZED,
    ),
    OracleCase(
        when="at most `max_successful` accepted, but no accepted request was in flight together "
        "with a refused one: the requests did not meet at the server, so serialization is not "
        "shown",
        outcome=Outcome.NOT_VERIFIABLE,
        detail=_NOT_CONCURRENT,
    ),
    OracleCase(
        when="more than `max_successful` were accepted, and one more identical request sent "
        "alone after the burst was accepted too: the operation is not once-only even one "
        "request at a time",
        outcome=Outcome.VIOLATION,
        detail=_NOT_ONCE_ONLY,
        confidence=Confidence.FIRM,
    ),
    OracleCase(
        when="more than `max_successful` were accepted (acceptances, not effects), and the "
        "request sent alone after the burst was not accepted: the duplicates passed together",
        outcome=Outcome.VIOLATION,
        detail=_RACE,
        confidence=Confidence.FIRM,
    ),
    OracleCase(
        when="none was accepted, and no answer was one that says nothing: the operation refused "
        "every attempt",
        outcome=Outcome.NOT_VERIFIABLE,
        detail=_OPERATION_FAILED,
    ),
    OracleCase(
        when="the prepared resource could not be created",
        outcome=Outcome.NOT_VERIFIABLE,
        detail=_NOT_CREATED,
    ),
)


class Test73RaceOperation(BaseModel):
    """A once-only operation to fire concurrently (config, no default)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    path: str = Field(
        min_length=1,
        description=(
            "Path of the once-only operation. With a resource, may hold its values and its "
            "{random} as {name}."
        ),
    )
    method: str = Field(default="POST", description="HTTP method of the operation (default POST).")
    body: dict[str, object] | None = Field(
        default=None,
        description=(
            "JSON body sent on every concurrent request (optional). With a resource, may hold "
            'its values and its "{random}" (the value its create request used, so the burst '
            "names what was just created: a coupon code), in quotes."
        ),
    )
    role: str = Field(
        default="user_a",
        min_length=1,
        description="Role whose credential performs the operation (default user_a).",
    )
    resource: str | None = Field(
        default=None,
        min_length=1,
        json_schema_extra=REFERS_TO_RESOURCE,
        description=(
            "Optional prepared resource (resources: in config.yaml) created once before the "
            "burst; its values and its {random} fill the path and the body, and it is removed "
            "at teardown."
        ),
    )

    @model_validator(mode="after")
    def placeholders_known(self, info: ValidationInfo) -> Test73RaceOperation:
        """Check path and body against the resource, when the resources are known."""
        resources = (info.context or {}).get(PARAMS_CONTEXT_RESOURCES)
        if resources is None:
            return self
        known: frozenset[str] = frozenset()
        if self.resource is not None:
            resource = resources.get(self.resource)
            if resource is None:
                defined = ", ".join(sorted(resources)) or "none"
                raise ValueError(
                    f"resource: '{self.resource}' is not defined in resources (defined: {defined})."
                )
            known = frozenset(resource.values) | {PLACEHOLDER_RANDOM}
        shown = ", ".join(f"{{{n}}}" for n in sorted(known)) or "none (no resource)"
        unknown = placeholder_names(self.path) - known
        if unknown:
            raise ValueError(
                f"path: unknown placeholder(s) {', '.join(f'{{{n}}}' for n in sorted(unknown))}; "
                f"known: {shown}."
            )
        if self.body is None:
            return self
        unquoted = unquoted_placeholders(self.body, known)
        if unquoted:
            raise ValueError(
                "body: write the placeholders in quotes, e.g. "
                f'"{{{sorted(unquoted)[0]}}}": unquoted, YAML reads them as a mapping.'
            )
        unknown = names_in(self.body) - known
        if unknown:
            raise ValueError(
                f"body: unknown placeholder(s) {', '.join(f'{{{n}}}' for n in sorted(unknown))}; "
                f"known: {shown}."
            )
        return self


class Test73Params(BaseModel):
    """Parameters of test 7.3."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    race_operation: Test73RaceOperation | None = Field(
        default=None,
        json_schema_extra=NEEDED_TO_RUN,
        examples=[
            {
                "path": "/api/v1/cart/coupons",
                "method": "POST",
                "body": {"code": "WELCOME10"},
                "role": "user_a",
                "resource": "cart",
            }
        ],
        description=(
            "The once-only operation to probe for a race condition. No default: unset, the "
            "engine records the test as SKIP before it runs."
        ),
    )
    concurrency: Annotated[int, Field(ge=2, le=50)] = Field(
        default=15,
        description="How many identical requests are fired at the same instant.",
    )
    max_successful: Annotated[int, Field(ge=1)] = Field(
        default=1,
        description=(
            "The largest number of concurrent requests that may succeed without a race. 1 for a "
            "strictly once-only operation (the default); raise it for a bounded quota."
        ),
    )


class Test73RaceConditions(BaseTest[Test73Params]):
    """Test 7.3 -- whether a once-only operation serializes concurrent attempts."""

    info = TestInfo(
        id="7.3",
        name="Race Conditions in Critical Operations",
        priority=1,
        strategy=TestStrategy.GREY_BOX,
        cwe="CWE-362",
        references=(
            # ASVS v5.0.0: 15.4.2 (Safe
            # Concurrency) -- a check and the action depending on it must be a
            # single atomic operation to prevent TOCTOU race conditions.
            Reference(standard=Standard.ASVS, id="v5.0.0-15.4.2"),
            # 2.3.4: business-logic locking so that limited
            # resources cannot be double-booked, the coupon case.
            Reference(standard=Standard.ASVS, id="v5.0.0-2.3.4"),
        ),
        tags=("business-logic", "concurrency"),
        needs=(Need.USER_ACCOUNT,),
        effect=Effect.STRESSES_TARGET,
        sub_tests=(_SUB,),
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
        Fire N concurrent identical requests and judge how many took effect.

        Args:
            target:  The run's target (surface, resources, path seed).
            context: Carries the acquired tokens.
            client:  The run's HTTP client (httpx is thread-safe for requests).
            store:   The test's evidence store.

        Returns:
            self._finish(), self._skip(...), or self._error(exc).
        """
        try:
            cfg = self.params(target)
            op = cfg.race_operation
            if op is None:  # NEEDED_TO_RUN; the engine normally SKIPs first.
                return self._skip("No race_operation configured for test 7.3.")
            try:
                acquire_tokens(target, context, client, required_roles=frozenset({op.role}))
            except (AuthenticationSetupError, SecurityClientError) as exc:
                return self._error(exc)
            parts = auth_parts(target, context, op.role)
            try:
                values = self._resource_values(target, context, client, op)
            except (ResourceSetupError, SecurityClientError) as exc:
                # A backend out of rotation or throttled refuses the creation:
                # nothing to probe.
                log.warning("test_7_3_object_not_created", error=str(exc))
                self._record(_SUB, Outcome.NOT_VERIFIABLE, _NOT_CREATED)
                return self._finish(message="The prepared resource could not be created.")
            path = str(render(op.path, values))
            if op.body is not None:
                # The burst names what the creation named (a coupon code with the
                # same {random}), so every run fires on a fresh object (a fixed
                # code would be used up by the first run).
                op = op.model_copy(update={"body": render(op.body, values)})
            records = self._fire(
                client, op, path, dict(parts.headers), dict(parts.params), cfg.concurrency
            )
            # What an accepted request did (a redemption, a fork) stays: the
            # test does not undo it, and names it (rule 7).
            for record in records:
                record_accepted_write(context, self.info.id, record, _WHY_OPERATION_EFFECT)
            control = None
            accepted = sum(category_of(r) == ResponseCategory.SERVED for r in records)
            if accepted > cfg.max_successful:
                # The sequential control: one more identical request, alone. A
                # race needs the duplicate to be refused when it does not race.
                control = self._send_alone(
                    client, op, path, dict(parts.headers), dict(parts.params)
                )
                if control is not None:
                    record_accepted_write(context, self.info.id, control, _WHY_CONTROL_EFFECT)
            self._judge_race(
                store, op, path, (records, control), cfg.concurrency, cfg.max_successful
            )
            return self._finish(message=f"{cfg.concurrency} concurrent {op.method} {path}.")
        except Exception as exc:  # noqa: BLE001 -- top-level guard (BaseTest contract)
            log.exception("test_7_3_unexpected_error", error=str(exc))
            return self._error(exc)

    def _resource_values(
        self,
        target: TargetContext,
        context: TestContext,
        client: SecurityClient,
        op: Test73RaceOperation,
    ) -> dict[str, str]:
        """Create the operation's prepared resource (if any): its values and its {random}."""
        if op.resource is None:
            return {}
        prepared = create_resource(target, context, client, op.resource, op.role, self.info.id)
        return {**prepared.values, PLACEHOLDER_RANDOM: prepared.request_values[PLACEHOLDER_RANDOM]}

    def _fire(
        self,
        client: SecurityClient,
        op: Test73RaceOperation,
        path: str,
        headers: dict[str, str],
        params: dict[str, str],
        concurrency: int,
    ) -> list[EvidenceRecord]:
        """
        Send `concurrency` identical requests at once and collect their records.

        The requests run in threads so they reach the server together; the
        records are judged afterwards on the main thread (the evidence store and
        the tally are not touched from the workers).
        """

        # The threads are released together: each waits at the barrier, so the
        # requests leave at once instead of as the pool starts its workers one
        # after the other. A thread that does not arrive in
        # time breaks the barrier and the others send anyway.
        start = threading.Barrier(concurrency, timeout=_BARRIER_TIMEOUT_SECONDS)

        def one() -> EvidenceRecord | None:
            try:
                start.wait()
            except threading.BrokenBarrierError:
                log.warning("test_7_3_barrier_broken")
            try:
                _response, record = client.request(
                    op.method.upper(),
                    path,
                    test_id=self.info.id,
                    headers=headers or None,
                    params=params or None,
                    json=op.body,
                )
            except SecurityClientError as exc:
                return exc.record
            return record

        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            results = list(pool.map(lambda _: one(), range(concurrency)))
        return [record for record in results if record is not None]

    def _judge_race(
        self,
        store: EvidenceStore,
        op: Test73RaceOperation,
        path: str,
        burst: tuple[list[EvidenceRecord], EvidenceRecord | None],
        concurrency: int,
        max_successful: int,
    ) -> None:
        """
        Judge the burst: count successes against the allowed maximum.

        Args:
            store:          The test's evidence store.
            op:             The operation fired.
            path:           Its rendered path.
            burst:          The burst's records, and the record of the request sent
                            alone after it (None when not sent or no record).
            concurrency:    The burst's size.
            max_successful: The accepted requests the operation allows.
        """
        records, control = burst
        successes = [r for r in records if category_of(r) == ResponseCategory.SERVED]
        self._log_others(records, successes)
        if not successes:
            # No success: say why. A server that was unavailable or failing is not an
            # operation that refused to run (a backend a gateway's health check took
            # out of service answers 503).
            spoiled = self._first_uninformative(records)
            if spoiled is not None:
                self._judge(spoiled[0], store, _SUB, Outcome.NOT_VERIFIABLE, spoiled[1])
                return
            self._record(_SUB, Outcome.NOT_VERIFIABLE, _OPERATION_FAILED)
            return
        if len(successes) <= max_successful:
            # Serialized means the others were refused (a 409, "already redeemed"),
            # not that the server fell over under the burst.
            spoiled = self._first_uninformative([r for r in records if r not in successes])
            if spoiled is not None:
                self._judge(spoiled[0], store, _SUB, Outcome.NOT_VERIFIABLE, spoiled[1])
                return
            refused = [r for r in records if r not in successes]
            met = next((s for s in successes if any(_overlap(s, other) for other in refused)), None)
            if met is None:
                # The accepted request was answered before (or after) every refused
                # one: nothing raced, so a refusal shows no serialization.
                self._judge(successes[0], store, _SUB, Outcome.NOT_VERIFIABLE, _NOT_CONCURRENT)
                return
            self._judge(met, store, _SUB, Outcome.ENFORCED, _SERIALIZED)
            return
        count = len(successes)
        if control is not None:
            self._step(control)
        if control is not None and category_of(control) == ResponseCategory.SERVED:
            finding = Finding(
                title=f"Once-only operation accepted again: {op.method} {path}",
                detail=(
                    f"{count} of {concurrency} identical requests to {op.method} {path} were "
                    f"accepted (2xx), above the allowed maximum of {max_successful}, and one more "
                    "identical request sent alone after the burst was accepted too: the operation "
                    "is not once-only even one request at a time, no concurrency is needed "
                    "(CWE-837, ASVS v5.0.0-2.3.4). This test sees acceptances, not effects: "
                    "confirm on the target's own state that the repeats took effect. Enforce the "
                    "once-only rule (a unique constraint, a used flag checked in the same "
                    "transaction)."
                ),
                confidence=Confidence.FIRM,
            )
            self._judge(control, store, _SUB, Outcome.VIOLATION, _NOT_ONCE_ONLY, finding)
            return
        # FIRM, not CERTAIN: the test counts accepted requests (2xx), not effects. A
        # server that answers 2xx to a duplicate it does not apply would look the
        # same (measured on crAPI: 15 accepted coupon applications credited 6).
        alone = (
            "one more identical request sent alone after the burst was not accepted, so the "
            "duplicates passed only together"
            if control is not None and category_of(control) not in UNINFORMATIVE_CATEGORIES
            else "whether a duplicate sent alone is refused is not known (the request sent alone "
            "after the burst got no answer that says something): the finding assumes it is"
        )
        finding = Finding(
            title=f"Race condition: {op.method} {path} accepted {count} times",
            detail=(
                f"{concurrency} identical requests to {op.method} {path} were fired at the same "
                f"instant; {len(successes)} were accepted (2xx), above the allowed maximum of "
                f"{max_successful}; {alone}. A once-only operation that is not serialized lets "
                "concurrent "
                "requests all pass the check and act (a TOCTOU race, CWE-362, ASVS "
                "v5.0.0-15.4.2), so the effect (a coupon, an order, a withdrawal) can happen "
                "several times. This test sees acceptances, not effects: confirm how many took "
                "effect on the target's own state. Make the check-then-act atomic (a database "
                "transaction, a unique constraint, or a lock)."
            ),
            confidence=Confidence.FIRM,
        )
        self._judge(successes[0], store, _SUB, Outcome.VIOLATION, _RACE, finding)
        log.info("test_7_3_race_detected", path=path, successes=len(successes), fired=concurrency)

    def _send_alone(
        self,
        client: SecurityClient,
        op: Test73RaceOperation,
        path: str,
        headers: dict[str, str],
        params: dict[str, str],
    ) -> EvidenceRecord | None:
        """
        Send the operation once more, alone, after the burst (the sequential control).

        Returns:
            Its record (one of a transport failure included), or None when none.
        """
        try:
            _response, record = client.request(
                op.method.upper(),
                path,
                test_id=self.info.id,
                headers=headers or None,
                params=params or None,
                json=op.body,
            )
        except SecurityClientError as exc:
            return exc.record
        return record

    def _first_uninformative(
        self, records: list[EvidenceRecord]
    ) -> tuple[EvidenceRecord, str] | None:
        """The first answer that says nothing about the guarantee, with its reason, or None."""
        for record in records:
            reason = self._uninformative(record, _SUB)
            if reason is not None:
                return record, reason
        return None

    def _log_others(self, records: list[EvidenceRecord], successes: list[EvidenceRecord]) -> None:
        """Log the non-successful concurrent requests as preparation steps (not judged)."""
        success_ids = {id(r) for r in successes}
        for record in records:
            if id(record) not in success_ids:
                self._step(record)


def _overlap(first: EvidenceRecord, second: EvidenceRecord) -> bool:
    """Whether two requests were in flight at the same time (dispatch to answer)."""
    first_end = first.timestamp_utc + timedelta(milliseconds=first.elapsed_ms or 0.0)
    second_end = second.timestamp_utc + timedelta(milliseconds=second.elapsed_ms or 0.0)
    return first.timestamp_utc < second_end and second.timestamp_utc < first_end
