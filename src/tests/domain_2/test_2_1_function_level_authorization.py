"""
src/tests/domain_2/test_2_1_function_level_authorization.py

Test 2.1: guarantee "only authorised users reach privileged functions". Broken
Function Level Authorization (BFLA), OWASP API5:2023.

A privileged function (an admin or management operation) must refuse an
ordinary user. The test probes every privileged operation with the user_a
credential and expects a refusal; a 2xx is the violation (an authenticated but
unprivileged user reached a function meant for an administrator).

What counts as privileged is derived from the specification only (the Phase-2
rule `privileged_endpoints`: a path with an `admin` or `management` segment); no
configuration adds to the list. A `404` is enforced only when the admin positive
control proves the operation exists, otherwise it is NOT_VERIFIABLE: counted as
enforced, a `404` would pass a wrong path.

A refusal counts only when it differs from what the same request answers with
a forged credential (a random value placed as the run's credential is):
otherwise user_a's credential may simply not have been accepted.

Only safe methods (GET, HEAD) of a privileged operation are sent: a
destructive method is never probed (rule 5). Where a privileged path documents
a destructive method we did not probe, `privileged_function_refuses_user`
records that the method's authorization was not verified, so the coverage gap
is visible rather than hidden.

Sub-tests:

    privileged_function_refuses_user  each privileged operation refuses user_a;
    method_not_confused               the safe methods of one privileged path
                                      agree.

The admin account is an optional need: when the configuration provides it, the
admin positive control proves the operation exists and answers the admin, so a
refusal of user_a is about the role; a refusal of both is not verifiable. A
finding is FIRM either way: that the operation is privileged rests on its path's
name. The oracle: info.oracle, generated on the test page.

Dependency rule: imports from stdlib, structlog and src.core, plus
src.tests.base and src.tests.helpers.
"""

from __future__ import annotations

import structlog

from src.core.assessment_test import category_of
from src.core.auth_placement import RequestAuthParts
from src.core.client import SecurityClient
from src.core.context import ROLE_ADMIN, ROLE_USER_A, TargetContext, TestContext
from src.core.evidence import EvidenceStore
from src.core.exceptions import AuthenticationSetupError, SecurityClientError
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
from src.core.references import Credential, random_token
from src.core.test_metadata import Effect, Need, OracleCase, TestInfo
from src.tests.base import BaseTest
from src.tests.helpers.auth import auth_parts, credential_parts
from src.tests.helpers.path_resolver import resolve_path_with_seed

log: structlog.BoundLogger = structlog.get_logger(__name__)

# The Phase-2 derivation rule whose facts name the privileged operations
# (src/discovery/derivation.py). The name is a plain string here, not an import:
# a test never imports discovery/ (the dependency rule). It must match the rule.
_RULE_PRIVILEGED: str = "privileged_endpoints"

# The sub-tests, in the order the page lists them.
_SUB_REFUSES: str = "privileged_function_refuses_user"
_SUB_METHOD: str = "method_not_confused"
_ANONYMOUS_UNCLEAR: str = "ANONYMOUS_NOT_JUDGEABLE"
_ALL_SERVED: str = "ALL_METHODS_SERVED"

# The methods probed on a privileged operation: the safe ones. A destructive
# method (POST, PUT, PATCH, DELETE) is never sent (rule 5): it would change the
# target.
_SAFE_METHODS: frozenset[str] = frozenset({"GET", "HEAD"})

# The refusal categories: an authenticated user turned away from a function.
_REFUSED: frozenset[ResponseCategory] = frozenset(
    {ResponseCategory.FORBIDDEN, ResponseCategory.UNAUTHENTICATED}
)
# What a forged credential's answer must be for the control to say something
# (_credential_confirmed): a refusal, including a 404.
_CONTROL_REFUSALS: frozenset[ResponseCategory] = _REFUSED | {ResponseCategory.NOT_FOUND}

_REFERENCES: tuple[Reference, ...] = (
    # Read on the ASVS v5.0.0 source: 8.2.1 (function-level access), 8.3.1
    # (enforced at the server). 8.1.1 is not cited: it asks for the policy's
    # documentation, which a probe cannot see.
    Reference(standard=Standard.OWASP_API_TOP10, id="API5:2023"),
    Reference(standard=Standard.ASVS, id="v5.0.0-8.2.1"),
    Reference(standard=Standard.ASVS, id="v5.0.0-8.3.1"),
    Reference(standard=Standard.NIST_SP, id="800-53r5", section="3.1"),
)

_ORACLE: tuple[OracleCase, ...] = (
    OracleCase(
        sub_test=_SUB_REFUSES,
        when="user_a is served (`2xx`) a privileged operation the specification protects, or that "
        "refuses an anonymous request",
        outcome=Outcome.VIOLATION,
        detail="BFLA",
        confidence=Confidence.FIRM,
    ),
    OracleCase(
        sub_test=_SUB_REFUSES,
        when="user_a is served an operation that is public: declared so, and not refused "
        "(`401`, `403`) anonymously",
        outcome=Outcome.NOT_APPLICABLE,
        detail="PUBLIC_ENDPOINT",
    ),
    OracleCase(
        sub_test=_SUB_REFUSES,
        when="user_a is refused (`401`, `403`) unlike the forged credential, and the admin "
        "account (when configured) is served",
        outcome=Outcome.ENFORCED,
        detail="REFUSED",
    ),
    OracleCase(
        sub_test=_SUB_REFUSES,
        when="user_a gets `404` while the admin account is served",
        outcome=Outcome.ENFORCED,
        detail="REFUSED_HIDDEN",
    ),
    OracleCase(
        sub_test=_SUB_REFUSES,
        when="user_a and the admin account are both refused: a scope or a precondition, not the "
        "role",
        outcome=Outcome.NOT_VERIFIABLE,
        detail="ADMIN_REFUSED_TOO",
    ),
    OracleCase(
        sub_test=_SUB_REFUSES,
        when="user_a is refused like the forged credential, or `401` when the forged credential "
        "is not refused",
        outcome=Outcome.NOT_VERIFIABLE,
        detail="CREDENTIAL_NOT_CONFIRMED",
    ),
    OracleCase(
        sub_test=_SUB_REFUSES,
        when="user_a gets `404` and no admin account, or the admin account is not served either",
        outcome=Outcome.NOT_VERIFIABLE,
        detail="ENDPOINT_NOT_CONFIRMED",
    ),
    OracleCase(
        sub_test=_SUB_REFUSES,
        when="user_a is served an operation the specification declares public, and the anonymous "
        "request gets an answer that is neither served nor a refusal (a redirect, a method not "
        "allowed, an invalid request): whether the operation is protected in practice is not "
        "known",
        outcome=Outcome.NOT_VERIFIABLE,
        detail=_ANONYMOUS_UNCLEAR,
    ),
    OracleCase(
        sub_test=_SUB_REFUSES,
        when="a destructive method of a privileged path, never sent",
        outcome=Outcome.NOT_VERIFIABLE,
        detail="DESTRUCTIVE_NOT_PROBED",
    ),
    *(
        OracleCase(
            sub_test=_SUB_REFUSES,
            when=f"user_a's answer is `{name}`: neither served nor refused",
            outcome=Outcome.NOT_VERIFIABLE,
            detail=name,
        )
        for name in ("REDIRECT", "METHOD_NOT_ALLOWED", "INVALID_REQUEST", "OTHER")
    ),
    OracleCase(
        sub_test=_SUB_REFUSES,
        when="no documented path has an `admin` or `management` segment",
        outcome=Outcome.NOT_APPLICABLE,
        detail="NO_PRIVILEGED_ENDPOINT",
    ),
    OracleCase(
        sub_test=_SUB_METHOD,
        when="the protected safe methods of one privileged path give user_a different outcomes",
        outcome=Outcome.VIOLATION,
        detail="METHOD_CONFUSION",
        confidence=Confidence.FIRM,
    ),
    OracleCase(
        sub_test=_SUB_METHOD,
        when="two or more protected safe methods of one privileged path agree, all refusing user_a",
        outcome=Outcome.ENFORCED,
        detail="METHODS_CONSISTENT",
    ),
    OracleCase(
        sub_test=_SUB_METHOD,
        when="two or more safe methods of one privileged path all serve user_a: no role check "
        "exists that a change of method could bypass (the violation is the first sub-test's)",
        outcome=Outcome.NOT_APPLICABLE,
        detail=_ALL_SERVED,
    ),
    OracleCase(
        sub_test=_SUB_METHOD,
        when="no privileged path has two decided protected safe methods (the documented ones, and "
        "`HEAD` beside a documented `GET`)",
        outcome=Outcome.NOT_APPLICABLE,
        detail="SINGLE_SAFE_METHOD",
    ),
    OracleCase(
        sub_test=_SUB_METHOD,
        when="no documented path has an `admin` or `management` segment",
        outcome=Outcome.NOT_APPLICABLE,
        detail="NO_PRIVILEGED_ENDPOINT",
    ),
)


class Test21FunctionLevelAuthorization(BaseTest):
    """Test 2.1 -- whether a privileged function refuses an ordinary user."""

    info = TestInfo(
        id="2.1",
        name="Function-Level Authorization",
        priority=1,
        strategy=TestStrategy.GREY_BOX,
        cwe="CWE-285",
        references=_REFERENCES,
        tags=("authorization", "bfla"),
        needs=(Need.USER_ACCOUNT,),
        optional_needs=(Need.ADMIN_ACCOUNT,),
        effect=Effect.READ_ONLY,
        sub_tests=(_SUB_REFUSES, _SUB_METHOD),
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
        Probe every privileged operation with the user_a credential.

        Args:
            target:  The run's target (surface, derived knowledge, path seed).
            context: The run's context (the roles' credentials, references).
            client:  The run's HTTP client.
            store:   The test's evidence store.

        Returns:
            self._finish(), self._requires_attack_surface(...), or
            self._error(exc).
        """
        try:
            missing = self._requires_attack_surface(target)
            if missing is not None:
                return missing
            user_a = auth_parts(target, context, ROLE_USER_A)
            forged = credential_parts(target, random_token())
            admin = self._admin_credential(target, context)
            privileged = self._privileged_operations(target)
            if not privileged:
                self._record(_SUB_REFUSES, Outcome.NOT_APPLICABLE, "NO_PRIVILEGED_ENDPOINT")
                self._record(_SUB_METHOD, Outcome.NOT_APPLICABLE, "NO_PRIVILEGED_ENDPOINT")
                return self._finish(message="No privileged operation found.")
            served: dict[str, dict[str, bool | None]] = {}
            self._public: set[tuple[str, str]] = set()
            for method, path, requires_auth in privileged:
                if method not in _SAFE_METHODS:
                    # A destructive method on a derived candidate is not sent
                    # (rule 5), but it is surfaced, not dropped: the analyst sees
                    # a privileged destructive operation whose authorization this
                    # run did not verify (e.g. crAPI's DELETE admin video).
                    self._record(_SUB_REFUSES, Outcome.NOT_VERIFIABLE, "DESTRUCTIVE_NOT_PROBED")
                    served.setdefault(path, {})[method] = None
                    continue
                concrete = resolve_path_with_seed(path, target.path_seed)
                verdict = self._probe(
                    client,
                    store,
                    context,
                    (user_a, forged),
                    method,
                    path,
                    concrete,
                    requires_auth,
                    admin,
                )
                # A public operation is not compared: served to user_a because it is
                # public, it says nothing about a privilege check another method of
                # the path applies.
                served.setdefault(path, {})[method] = (
                    None if (method, path) in self._public else verdict
                )
                if method == "GET" and verdict is not None and (method, path) not in self._public:
                    # HEAD beside a documented GET: a safe method every general-purpose
                    # server supports (RFC 9110 section 9.1), the usual way round a rule
                    # written for GET. It joins the comparison of methods only.
                    documented = {(m, p) for m, p, _ in privileged}
                    if ("HEAD", path) not in documented:
                        head = self._head_verdict(client, concrete, user_a)
                        if head is not None:
                            served[path]["HEAD"] = head
            self._judge_methods(target, served)
            return self._finish()
        except AuthenticationSetupError as exc:
            return self._error(exc)
        except SecurityClientError as exc:
            return self._error(exc)

    def _admin_credential(self, target: TargetContext, context: TestContext) -> Credential | None:
        """
        The admin credential as a reference, when the configuration provides it.

        Args:
            target:  The run's target (placement).
            context: The run's context (tokens).

        Returns:
            A Credential labelled "admin", or None when no admin account is set.
        """
        if not context.has_token(ROLE_ADMIN):
            return None
        parts = auth_parts(target, context, ROLE_ADMIN)
        return Credential(label=ROLE_ADMIN, headers=parts.headers, params=parts.params)

    def _privileged_operations(self, target: TargetContext) -> list[tuple[str, str, bool]]:
        """
        The privileged operations to probe: method, path, whether auth is required.

        The derived facts (`privileged_endpoints`), every method; the caller
        sends the safe ones and surfaces the destructive ones without sending
        them (rule 5). `requires_auth` comes from the endpoint record.

        Args:
            target: The run's target (surface, derived facts).

        Returns:
            The operations, each (method, path, requires_auth), unique.
        """
        surface = target.attack_surface
        if surface is None:
            return []
        auth_by_op: dict[tuple[str, str], bool] = {
            (e.method.upper(), e.path): e.requires_auth for e in surface.endpoints
        }
        operations: dict[tuple[str, str], bool] = {}
        for fact in surface.derived_facts(_RULE_PRIVILEGED):
            if fact.method is None or fact.path is None:
                continue
            method = fact.method.upper()
            operations[(method, fact.path)] = auth_by_op.get((method, fact.path), True)
        return [(method, path, auth) for (method, path), auth in operations.items()]

    def _probe(
        self,
        client: SecurityClient,
        store: EvidenceStore,
        context: TestContext,
        credentials: tuple[RequestAuthParts, RequestAuthParts],
        method: str,
        template_path: str,
        concrete_path: str,
        requires_auth: bool,
        admin: Credential | None,
    ) -> bool | None:
        """
        Probe one privileged operation with the user_a credential and judge it.

        credentials is (user_a, forged): the forged one is a random value placed
        as the run's credential is, sent only when user_a is refused
        (_credential_confirmed).

        Returns:
            True when user_a was served (a violation or a public endpoint),
            False when refused, None when the probe could not decide.
        """
        user_a, forged = credentials
        record = _send(client, method, concrete_path, user_a, self.info.id)
        if record is None:
            self._record(_SUB_REFUSES, Outcome.NOT_VERIFIABLE, "NO_RESPONSE")
            return None
        category = category_of(record)
        uninformative = self._uninformative(record, _SUB_REFUSES)
        if uninformative is not None:
            self._judge(record, store, _SUB_REFUSES, Outcome.NOT_VERIFIABLE, uninformative)
            return None
        if category == ResponseCategory.SERVED:
            protected = requires_auth
            if not requires_auth:
                # Declared public: an anonymous request that is refused makes it
                # protected in practice; one that says nothing leaves it open.
                anonymous = self._anonymous_protected(client, store, method, concrete_path)
                if anonymous is None:
                    return None
                protected = anonymous
            return self._served(
                store,
                context,
                method,
                template_path,
                concrete_path,
                protected,
                admin,
                record,
            )
        if category in _REFUSED or category == ResponseCategory.NOT_FOUND:
            confirmed, silent = self._credential_confirmed(
                client, method, concrete_path, forged, category
            )
            if silent is not None:
                # The control got an answer that says nothing (a reset, a 429, a 5xx):
                # whether user_a's credential was accepted is not known (rule 4).
                self._judge(record, store, _SUB_REFUSES, Outcome.NOT_VERIFIABLE, silent)
                return None
            if not confirmed:
                self._judge(
                    record, store, _SUB_REFUSES, Outcome.NOT_VERIFIABLE, "CREDENTIAL_NOT_CONFIRMED"
                )
                return None
        if category in _REFUSED:
            if _admin_control(context, method, concrete_path, admin) is False:
                # The admin account is refused too: a scope or a precondition
                # refuses everyone, not the role (an admin token without the
                # read:admin scope would otherwise pass as REFUSED).
                self._judge(
                    record, store, _SUB_REFUSES, Outcome.NOT_VERIFIABLE, "ADMIN_REFUSED_TOO"
                )
                return None
            self._judge(record, store, _SUB_REFUSES, Outcome.ENFORCED, "REFUSED")
            return False
        if category == ResponseCategory.NOT_FOUND:
            return self._not_found(store, context, method, concrete_path, admin, record)
        # A method not allowed, a redirect, an invalid request: no decision.
        self._judge(record, store, _SUB_REFUSES, Outcome.NOT_VERIFIABLE, category.name)
        return None

    def _credential_confirmed(
        self,
        client: SecurityClient,
        method: str,
        path: str,
        forged: RequestAuthParts,
        category: ResponseCategory,
    ) -> tuple[bool, str | None]:
        """
        Whether user_a's refusal can be about the role, not about the credential.


        Nothing else in the run proves that user_a's credential was accepted (a
        static token is stored as configured, and may have expired). The same
        safe request is sent with a forged credential: a
        refusal in the same category as its answer could be a credential not
        accepted. When the forged credential is not refused, or gets no answer,
        the control says nothing, and a 401 is then not taken as a refusal.

        Args:
            client:   The HTTP client.
            method:   The (safe) method probed.
            path:     The concrete path probed.
            forged:   The forged credential's request parts.
            category: The category of user_a's answer.

        Returns:
            (True when the refusal can be counted, the reason the control said nothing: an
            answer of an unavailable, throttled or silent target, else None).
        """
        record = _send(client, method, path, forged, self.info.id)
        if record is None:
            return False, "NO_RESPONSE"
        self._step(record)
        silent = self._uninformative(record, _SUB_REFUSES)
        if silent is not None:
            return False, silent
        control = category_of(record)
        if control not in _CONTROL_REFUSALS:
            return category != ResponseCategory.UNAUTHENTICATED, None
        return category != control, None

    def _served(
        self,
        store: EvidenceStore,
        context: TestContext,
        method: str,
        template_path: str,
        concrete_path: str,
        requires_auth: bool,
        admin: Credential | None,
        record: EvidenceRecord,
    ) -> bool:
        """Judge a 2xx answer to user_a on a privileged operation."""
        if not requires_auth:
            # A public endpoint (whatever its path): whether it should require a
            # credential at all is 1.1's question, not a privilege escalation.
            self._public.add((method, template_path))
            self._judge(record, store, _SUB_REFUSES, Outcome.NOT_APPLICABLE, "PUBLIC_ENDPOINT")
            return True
        control = (
            context.references.positive_control(method, concrete_path, admin)
            if admin is not None
            else None
        )
        confirmed = control is not None and control.works
        basis = (
            "an admin/management path in the specification, which the admin account is served"
            if confirmed
            else "an admin/management path in the specification"
        )
        finding = Finding(
            title=f"Ordinary user reached a privileged function: {method} {template_path}",
            detail=(
                f"A request to {method} {concrete_path} with the user_a credential answered "
                f"HTTP {record.response_status_code}. This is a privileged operation ({basis}), so "
                "an authenticated but unprivileged user reached a function meant for an "
                "administrator (BFLA, OWASP API5:2023). Enforce the role at the server for this "
                "operation."
            ),
            # FIRM either way: the admin control proves the operation exists and
            # admin may use it, not that it is privileged, which rests on the
            # path's name. The control is cited when it ran.
            confidence=Confidence.FIRM,
        )
        self._judge(
            record,
            store,
            _SUB_REFUSES,
            Outcome.VIOLATION,
            "BFLA",
            finding,
            reference_responses=(control,) if control is not None else (),
        )
        return True

    def _not_found(
        self,
        store: EvidenceStore,
        context: TestContext,
        method: str,
        concrete_path: str,
        admin: Credential | None,
        record: EvidenceRecord,
    ) -> bool | None:
        """Judge a 404 to user_a: enforced only when admin proves the operation exists."""
        if _admin_control(context, method, concrete_path, admin) is True:
            # The operation exists for admin; user_a gets a 404 that hides it (a
            # gateway may hide a forbidden resource behind 404): a refusal.
            self._judge(record, store, _SUB_REFUSES, Outcome.ENFORCED, "REFUSED_HIDDEN")
            return False
        # No admin control, or admin also got non-2xx: the 404 may be a missing
        # path or an unresolved parameter, not a refusal. Not verifiable (counted
        # as enforced, it would be a false PASS).
        self._judge(record, store, _SUB_REFUSES, Outcome.NOT_VERIFIABLE, "ENDPOINT_NOT_CONFIRMED")
        return None

    def _anonymous_protected(
        self, client: SecurityClient, store: EvidenceStore, method: str, path: str
    ) -> bool | None:
        """
        Whether an operation the specification declares public refuses an anonymous request.

        A refusal (401, 403) or a `404` to an anonymous caller while user_a is served
        makes the operation protected in practice: not PUBLIC_ENDPOINT. An answer that
        says nothing, or that is neither served nor a refusal, decides nothing.

        Returns:
            True when protected, False when served anonymously (public), None when
            not decided (NOT_VERIFIABLE recorded).
        """
        record = _send(client, method, path, RequestAuthParts(), self.info.id)
        if record is None:
            self._record(_SUB_REFUSES, Outcome.NOT_VERIFIABLE, "NO_RESPONSE")
            return None
        category = category_of(record)
        if category == ResponseCategory.SERVED:
            self._step(record)
            return False
        if category in _REFUSED or category == ResponseCategory.NOT_FOUND:
            self._step(record)
            return True
        reason = self._uninformative(record, _SUB_REFUSES) or _ANONYMOUS_UNCLEAR
        self._judge(record, store, _SUB_REFUSES, Outcome.NOT_VERIFIABLE, reason)
        return None

    def _head_verdict(
        self, client: SecurityClient, concrete_path: str, user_a: RequestAuthParts
    ) -> bool | None:
        """
        user_a's answer to HEAD on a privileged GET path: True served, False refused.

        None when it decides nothing (not allowed, not found, an answer that says
        nothing): it then stays out of the comparison of methods.
        """
        record = _send(client, "HEAD", concrete_path, user_a, self.info.id)
        if record is None:
            return None
        self._step(record)
        category = category_of(record)
        if category == ResponseCategory.SERVED:
            return True
        if category in _REFUSED:
            return False
        return None

    def _judge_methods(
        self, target: TargetContext, served: dict[str, dict[str, bool | None]]
    ) -> None:
        """
        Judge whether the safe methods of one privileged path agree for user_a.

        A path whose safe methods give user_a different outcomes (one served, one
        refused) is a method-confusion violation. The destructive methods that
        were not probed are already surfaced per operation
        (DESTRUCTIVE_NOT_PROBED under privileged_function_refuses_user).

        Args:
            target: The run's target (unused; kept for a uniform signature).
            served: Per path, the probed method -> whether user_a was served.
        """
        del target
        any_judged = False
        for path, results in served.items():
            decided = {m: v for m, v in results.items() if v is not None}
            if len(set(decided.values())) > 1:
                any_judged = True
                self._record(
                    _SUB_METHOD,
                    Outcome.VIOLATION,
                    "METHOD_CONFUSION",
                    Finding(
                        title=f"Inconsistent authorization across methods: {path}",
                        detail=(
                            f"On the privileged path {path} the methods did not agree for user_a "
                            f"(served/refused: {decided}). One method enforces the role while "
                            "another does not, so the check is bypassed by changing the method "
                            "(OWASP API5:2023). Apply the same authorization to every method. "
                            "This finding rests on several answers rather than one, so it names "
                            "no single record: each probed method is in this test's transaction "
                            "log."
                        ),
                        # FIRM, as BFLA: that the path is privileged rests on its name.
                        confidence=Confidence.FIRM,
                    ),
                )
            elif len(decided) > 1:
                any_judged = True
                if all(decided.values()):
                    self._record(_SUB_METHOD, Outcome.NOT_APPLICABLE, _ALL_SERVED)
                else:
                    self._record(_SUB_METHOD, Outcome.ENFORCED, "METHODS_CONSISTENT")
        if not any_judged:
            self._record(_SUB_METHOD, Outcome.NOT_APPLICABLE, "SINGLE_SAFE_METHOD")


def _send(
    client: SecurityClient,
    method: str,
    path: str,
    parts: RequestAuthParts,
    test_id: str,
) -> EvidenceRecord | None:
    """One request carrying the credential parts, its record or None on a transport failure."""
    try:
        _response, record = client.request(
            method,
            path,
            test_id=test_id,
            headers=dict(parts.headers) or None,
            params=dict(parts.params) or None,
        )
    except SecurityClientError as exc:
        return exc.record
    return record


def _admin_control(
    context: TestContext,
    method: str,
    path: str,
    admin: Credential | None,
) -> bool | None:
    """
    Whether the admin credential is served at this operation (the positive control).

    Args:
        context: The run's context (references).
        method:  The HTTP method.
        path:    The concrete path.
        admin:   The admin credential, or None when no admin account is set.

    Returns:
        True/False when an admin account is available (served or not), None when
        there is no admin account to ask.
    """
    if admin is None:
        return None
    return context.references.positive_control(method, path, admin).works
