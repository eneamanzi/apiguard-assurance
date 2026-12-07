"""
src/tests/domain_2/test_2_4_authorization_consistency.py

Test 2.4: guarantee "authorization is consistent across equivalent endpoints".
OWASP API8:2023.

An older or alternative version of an operation must enforce the same
authorization as the documented one. The classic failure is a versioning drift:
`GET /api/v2/users/{id}` requires a credential, the new or old
`GET /api/v3/users/{id}` forgets the check (crAPI challenge 3 reaches an older
version of the password-reset flow).

The equivalent endpoints are the version siblings derived in Phase 2
(`version_siblings`): the undocumented API versions next to the documented ones.
For each documented safe operation, the test sends the **same request without
a credential** to both the documented path and its sibling, and compares: the
documented one must refuse (one it serves is public, not judged); if the
sibling serves it,
the sibling dropped the check. The violation is proven by contrast (the
documented operation refuses the very same unauthenticated request), so it does
not rest on the heuristic alone.

Only safe methods are sent, without a credential: the test changes nothing and
needs no account (BLACK_BOX). It does not ask whether the sibling exists as a
shadow path (that is 0.1); it asks whether, where it exists, it enforces the
same policy (rule 10).

Sub-test: `version_sibling_consistent`.

Dependency rule: imports from stdlib, structlog and src.core, plus
src.tests.base and src.tests.helpers.
"""

from __future__ import annotations

import re

import structlog

from src.core.assessment_test import category_of
from src.core.client import SecurityClient
from src.core.context import TargetContext, TestContext
from src.core.evidence import EvidenceStore
from src.core.exceptions import SecurityClientError
from src.core.models import (
    Confidence,
    EvidenceRecord,
    Finding,
    InfoNote,
    Outcome,
    Reference,
    ResponseCategory,
    Standard,
    TestResult,
    TestStrategy,
)
from src.core.references import RANDOM_SEGMENT, CalibrationPoint, fingerprint_of
from src.core.test_metadata import Effect, OracleCase, TestInfo
from src.tests.base import BaseTest
from src.tests.helpers.path_resolver import resolve_path_with_seed

log: structlog.BoundLogger = structlog.get_logger(__name__)

# The Phase-2 rule whose facts name the version siblings, and the shape of a
# version segment (src/discovery/derivation.py). Written here, not imported: a
# test never imports discovery/ (the dependency rule); both must match the rule.
_RULE_VERSION_SIBLINGS: str = "version_siblings"
VERSION_SEGMENT: re.Pattern[str] = re.compile(r"^v\d+(\.\d+)*$", re.IGNORECASE)

# The single sub-test.
_SUB: str = "version_sibling_consistent"

# How many of a version's operations must answer 404 before the whole version is
# taken as absent: one 404 may be one operation the version lacks, not the
# version.
_ABSENCE_PROBES: int = 3

# The methods sent without a credential: the safe ones (the test changes nothing).
_SAFE_METHODS: frozenset[str] = frozenset({"GET", "HEAD"})

# The refusal categories: the request without a credential was turned away.
_REFUSED: frozenset[ResponseCategory] = frozenset(
    {ResponseCategory.UNAUTHENTICATED, ResponseCategory.FORBIDDEN}
)

_REFERENCES: tuple[Reference, ...] = (
    # API9:2023 (Improper Inventory Management): an older version still deployed
    # without the current version's controls. ASVS v5.0.0 6.3.4: no
    # undocumented pathway, the controls enforced consistently; 8.1.1 is not
    # cited: it asks for the policy's documentation.
    Reference(standard=Standard.OWASP_API_TOP10, id="API9:2023"),
    Reference(standard=Standard.OWASP_API_TOP10, id="API8:2023"),
    Reference(standard=Standard.ASVS, id="v5.0.0-6.3.4"),
    Reference(standard=Standard.CWE, id="CWE-288"),
    Reference(standard=Standard.NIST_SP, id="800-53r5", section="3.1"),
)

_ORACLE: tuple[OracleCase, ...] = (
    OracleCase(
        when="the documented operation refuses an anonymous request and its version sibling "
        "serves it (`2xx`), unlike a random path under that version: it assumes the sibling is "
        "the same operation in another version",
        outcome=Outcome.VIOLATION,
        detail="VERSION_DROPS_AUTH",
        confidence=Confidence.FIRM,
    ),
    OracleCase(
        when="the same, the random path's answer unreliable: it also assumes the sibling is not a "
        "catch-all",
        outcome=Outcome.VIOLATION,
        detail="VERSION_DROPS_AUTH",
        confidence=Confidence.TENTATIVE,
    ),
    OracleCase(
        when="the sibling is served exactly as a random path under its version (a catch-all)",
        outcome=Outcome.NOT_VERIFIABLE,
        detail="SERVED_LIKE_UNKNOWN",
    ),
    OracleCase(
        when="both refuse, and a random path under the sibling's version is not refused alike",
        outcome=Outcome.ENFORCED,
        detail="SIBLING_REFUSED",
    ),
    OracleCase(
        when="the sibling is refused exactly as a random path under its version",
        outcome=Outcome.NOT_VERIFIABLE,
        detail="REFUSED_BEFORE_ROUTING",
    ),
    OracleCase(
        when="the sibling is refused and a random path under its version answers unstably",
        outcome=Outcome.NOT_VERIFIABLE,
        detail="CALIBRATION_UNSTABLE",
    ),
    OracleCase(
        when="the documented operation answers neither `2xx` nor a refusal (`404`, ...)",
        outcome=Outcome.NOT_VERIFIABLE,
        detail="DOCUMENTED_NOT_JUDGEABLE",
    ),
    *(
        OracleCase(
            when=f"the sibling's answer is `{name}`", outcome=Outcome.NOT_VERIFIABLE, detail=name
        )
        for name in ("REDIRECT", "METHOD_NOT_ALLOWED", "INVALID_REQUEST", "OTHER")
    ),
    OracleCase(
        when="the documented operation is served without a credential",
        outcome=Outcome.NOT_APPLICABLE,
        detail="DOCUMENTED_NOT_PROTECTED",
    ),
    OracleCase(
        when="the sibling answers `404`", outcome=Outcome.NOT_APPLICABLE, detail="SIBLING_ABSENT"
    ),
    OracleCase(
        when="up to three siblings answer `404` while their documented operation does not, and "
        "none answers otherwise",
        outcome=Outcome.NOT_APPLICABLE,
        detail="VERSION_ABSENT",
    ),
    OracleCase(
        when="no safe operation has a version sibling",
        outcome=Outcome.NOT_APPLICABLE,
        detail="NO_VERSION_SIBLING",
    ),
)


class Test24AuthorizationConsistency(BaseTest):
    """
    Test 2.4 -- whether a version sibling enforces the same authorization.

    The oracle is in the module docstring and on the test page.
    """

    info = TestInfo(
        id="2.4",
        name="Authorization Consistency",
        priority=1,
        strategy=TestStrategy.BLACK_BOX,
        cwe="CWE-285",
        references=_REFERENCES,
        tags=("authorization", "consistency"),
        effect=Effect.READ_ONLY,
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
        Compare each documented safe operation with its version siblings, no credential.

        Args:
            target:  The run's target (surface, derived knowledge, path seed).
            context: The run's context (the reference responses: what an unknown path answers).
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
            groups = self._sibling_pairs(target)
            if not groups:
                self._record(_SUB, Outcome.NOT_APPLICABLE, "NO_VERSION_SIBLING")
                return self._finish(message="No documented safe operation has a version sibling.")
            absent: list[str] = [
                candidate
                for candidate, pairs in groups.items()
                if self._compare_version(client, store, target, candidate, (pairs, context))
            ]
            if len(absent) == len(groups):
                # Every candidate version the specification suggested is absent
                # from the target: there is no second version whose policy could
                # disagree, and the test would otherwise SKIP without a reason.
                suggested = ", ".join(sorted(absent))
                return self._finish(
                    notes=[
                        InfoNote(
                            title="No second version to compare",
                            detail=(
                                f"The specification suggests {suggested} next to the "
                                "documented version, but the target answers 404 there, so no "
                                "two versions of the same operation exist to compare."
                            ),
                        )
                    ]
                )
            return self._finish()
        except SecurityClientError as exc:
            return self._error(exc)

    def _sibling_pairs(self, target: TargetContext) -> dict[str, list[tuple[str, str, str]]]:
        """
        The comparison pairs, grouped by version candidate so a whole absent
        version is skipped with a few probes (up to three pairs).

        For each version-sibling candidate (`/identity/api/v3`) and each
        documented safe-method operation (protected or not by the
        specification) under the same base but a different version, build the
        sibling path by swapping the version.

        Args:
            target: The run's target (surface, derived facts).

        Returns:
            candidate prefix (`/identity/api/v3`) -> list of
            (method, documented path, sibling path), unique.
        """
        surface = target.attack_surface
        if surface is None:
            return {}
        # Every safe operation, protected or not by the specification: the test
        # measures that the documented one refuses an anonymous request (a
        # specification without `security` would otherwise hide every pair).
        protected = [e for e in surface.endpoints if e.method.upper() in _SAFE_METHODS]
        groups: dict[str, list[tuple[str, str, str]]] = {}
        seen: set[tuple[str, str, str]] = set()
        for fact in surface.derived_facts(_RULE_VERSION_SIBLINGS):
            base, _, cand_version = fact.value.rpartition("/")
            if not VERSION_SEGMENT.match(cand_version):
                continue
            for endpoint in protected:
                sibling = _swap_version(endpoint.path, base, cand_version)
                if sibling is None:
                    continue
                key = (endpoint.method.upper(), endpoint.path, sibling)
                if key in seen:
                    continue
                seen.add(key)
                groups.setdefault(fact.value, []).append(key)
        return groups

    def _compare_version(
        self,
        client: SecurityClient,
        store: EvidenceStore,
        target: TargetContext,
        candidate: str,
        group: tuple[list[tuple[str, str, str]], TestContext],
    ) -> bool:
        """
        Compare every pair of one version candidate, after checking the version
        exists at all.

        Siblings are probed first, in order: when _ABSENCE_PROBES of them answer
        404 while their documented operation does not (or every such pair does,
        with fewer of them), and no sibling answered otherwise, the candidate
        version is taken as absent and the whole group is one
        NOT_APPLICABLE/VERSION_ABSENT instead of a probe per endpoint (a large
        API with a single documented version would otherwise send hundreds of
        requests for nothing). A pair whose documented operation answers 404
        as well says nothing about the version and is not counted.

        Args:
            client:    The run's HTTP client.
            store:     The test's evidence store.
            target:    The run's target (path seed).
            candidate: The candidate version prefix, e.g. `/identity/api/v3`.
            group:     The (method, documented, sibling) triples of this version,
                       and the run's context (reference responses).

        Returns:
            True when the candidate version is absent from the target, so the
            whole group was judged NOT_APPLICABLE without probing each pair.
        """
        pairs, context = group
        probes: list[EvidenceRecord] = []
        # The sample, by a stated rule: one pair per first path segment after the
        # version, in the specification's order, then the next of each segment, so a
        # version that keeps only some operations is not decided from the first ones.
        pairs = _sampled(pairs, candidate)
        # A sibling's 404 is evidence of an absent version only when the
        # documented operation, asked as well, does not answer 404 too: on
        # Forgejo the first three pairs are activitypub reads that answer 404 in
        # v1, so an existing v2 would otherwise be taken for an absent one.
        informative = 0
        answered = False
        exhausted = True
        method = pairs[0][0]
        for method, documented, sibling in pairs:
            probe = _send(
                client, method, resolve_path_with_seed(sibling, target.path_seed), self.info.id
            )
            if probe is None or category_of(probe) != ResponseCategory.NOT_FOUND:
                if probe is not None:
                    probes.append(probe)
                answered = True
                break
            probes.append(probe)
            own = _send(
                client, method, resolve_path_with_seed(documented, target.path_seed), self.info.id
            )
            if own is not None:
                probes.append(own)
            if (
                own is None
                or category_of(own) == ResponseCategory.NOT_FOUND
                or self._uninformative(own, _SUB) is not None
            ):
                # An answer that says nothing (a 429, a 5xx) is no evidence that the
                # version is absent (rule 4).
                continue
            informative += 1
            if informative == _ABSENCE_PROBES:
                exhausted = False
                break
        for probe in probes:
            self._step(probe)
        if not answered and informative > 0 and (informative == _ABSENCE_PROBES or exhausted):
            self._record(_SUB, Outcome.NOT_APPLICABLE, "VERSION_ABSENT")
            return True
        # What a random path right under this version answers, for each
        # method (cached by the references): one point per method, not one for
        # every pair.
        for method, documented, sibling in pairs:
            unknown = context.references.calibration(f"{candidate}/{RANDOM_SEGMENT}", method)
            self._compare(client, store, (method, documented, sibling), target, unknown)
        return False

    def _compare(
        self,
        client: SecurityClient,
        store: EvidenceStore,
        pair: tuple[str, str, str],
        target: TargetContext,
        unknown: CalibrationPoint,
    ) -> None:
        """
        Send the unauthenticated request to the documented path and its sibling.

        Args:
            client:  The run's HTTP client.
            store:   The test's evidence store.
            pair:    (method, documented path, sibling path): the safe method
                     and the two template paths.
            target:  The run's target (path seed).
            unknown: The calibration point of a random path right under the
                     sibling's version, for this method.
        """
        method, documented, sibling = pair
        doc_record = _send(
            client, method, resolve_path_with_seed(documented, target.path_seed), self.info.id
        )
        if doc_record is None:
            self._record(_SUB, Outcome.NOT_VERIFIABLE, "NO_RESPONSE")
            return
        silent = self._uninformative(doc_record, _SUB)
        if silent is not None:
            self._judge(doc_record, store, _SUB, Outcome.NOT_VERIFIABLE, silent)
            return
        if category_of(doc_record) not in _REFUSED:
            self._step(doc_record)
            if category_of(doc_record) == ResponseCategory.SERVED:
                # Public: no protected policy to be inconsistent with (1.1's
                # question, not this one).
                self._record(_SUB, Outcome.NOT_APPLICABLE, "DOCUMENTED_NOT_PROTECTED")
            else:
                # A 404, a 5xx, a 429: whether it is protected is not known
                # (rule 4), so not "not protected".
                self._record(_SUB, Outcome.NOT_VERIFIABLE, "DOCUMENTED_NOT_JUDGEABLE")
            return
        self._step(doc_record)
        sib_path = resolve_path_with_seed(sibling, target.path_seed)
        sib_record = _send(client, method, sib_path, self.info.id)
        if sib_record is None:
            self._record(_SUB, Outcome.NOT_VERIFIABLE, "NO_RESPONSE")
            return
        category = category_of(sib_record)
        uninformative = self._uninformative(sib_record, _SUB)
        if uninformative is not None:
            self._judge(sib_record, store, _SUB, Outcome.NOT_VERIFIABLE, uninformative)
            return
        if category == ResponseCategory.SERVED:
            if not unknown.reliable or unknown.fingerprint is None:
                confidence = Confidence.TENTATIVE
            elif fingerprint_of(sib_record) == unknown.fingerprint:
                # A random path under the version is served the same (a
                # catch-all, a single-page app behind `/`): not the operation
                # and not a violation.
                self._judge(
                    sib_record,
                    store,
                    _SUB,
                    Outcome.NOT_VERIFIABLE,
                    "SERVED_LIKE_UNKNOWN",
                    reference_responses=(unknown,),
                )
                return
            else:
                confidence = Confidence.FIRM
            self._judge(
                sib_record,
                store,
                _SUB,
                Outcome.VIOLATION,
                "VERSION_DROPS_AUTH",
                Finding(
                    title=f"Version sibling drops the authorization check: {method} {sib_path}",
                    detail=(
                        f"The documented operation {method} {documented} refuses an "
                        f"unauthenticated request (HTTP {doc_record.response_status_code}), but "
                        f"its version sibling {method} {sib_path} served it "
                        f"(HTTP {sib_record.response_status_code}). An older or alternative "
                        "version enforces a different policy, so the control is bypassed by "
                        "changing the version (OWASP API9:2023, CWE-288). This assumes the sibling "
                        "is the same operation in another version (a redesigned, intentionally "
                        "public operation would read the same). Apply the same "
                        "authorization to every version, or retire the undocumented one."
                    ),
                    confidence=confidence,
                    # The documented operation's refusal is half of the proof.
                    supporting_refs=[doc_record.record_id],
                ),
                # CERTAIN rests on the random path under the version, answered
                # differently: its calibration is cited too.
                reference_responses=(unknown,) if confidence == Confidence.CERTAIN else (),
            )
            return
        if category == ResponseCategory.NOT_FOUND:
            self._judge(sib_record, store, _SUB, Outcome.NOT_APPLICABLE, "SIBLING_ABSENT")
            return
        if category in _REFUSED:
            # A refusal is the sibling's own only if a random path right under
            # its version is not refused alike: crAPI's identity service answers
            # 401 to any path, so the refusal said nothing there.
            if not unknown.reliable or unknown.fingerprint is None:
                self._judge(sib_record, store, _SUB, Outcome.NOT_VERIFIABLE, "CALIBRATION_UNSTABLE")
                return
            if fingerprint_of(sib_record) == unknown.fingerprint:
                self._judge(
                    sib_record,
                    store,
                    _SUB,
                    Outcome.NOT_VERIFIABLE,
                    "REFUSED_BEFORE_ROUTING",
                    reference_responses=(unknown,),
                )
                return
            self._judge(
                sib_record,
                store,
                _SUB,
                Outcome.ENFORCED,
                "SIBLING_REFUSED",
                reference_responses=(unknown,),
            )
            return
        self._judge(sib_record, store, _SUB, Outcome.NOT_VERIFIABLE, category.name)


def _swap_version(path: str, base: str, cand_version: str) -> str | None:
    """
    The sibling of a path under `base`, with its version segment set to cand_version.

    Args:
        path:         A documented path, e.g. /identity/api/v2/user/dashboard.
        base:         The base of the version candidate, e.g. /identity/api.
        cand_version: The candidate version segment, e.g. v3.

    Returns:
        The sibling path (/identity/api/v3/user/dashboard), or None when `path`
        is not under `base` with a version segment right after it, or when its
        version already equals the candidate.
    """
    if not path.startswith(base + "/"):
        return None
    remainder = path[len(base) + 1 :]
    head, _, tail = remainder.partition("/")
    if not VERSION_SEGMENT.match(head) or head == cand_version:
        return None
    return f"{base}/{cand_version}/{tail}" if tail else f"{base}/{cand_version}"


def _send(client: SecurityClient, method: str, path: str, test_id: str) -> EvidenceRecord | None:
    """One unauthenticated request, its record or None on a transport failure."""
    try:
        _response, record = client.request(method, path, test_id=test_id)
    except SecurityClientError as exc:
        return exc.record
    return record


def _sampled(pairs: list[tuple[str, str, str]], candidate: str) -> list[tuple[str, str, str]]:
    """
    The pairs in the order the absence of a version is probed.

    One pair per first path segment after the version, then the second of each
    segment, and so on (round robin, the specification's order inside a segment):
    the first probes cover as many parts of the API as there are segments.
    """
    by_segment: dict[str, list[tuple[str, str, str]]] = {}
    for pair in pairs:
        rest = pair[2].removeprefix(candidate).lstrip("/")
        by_segment.setdefault(rest.split("/", 1)[0], []).append(pair)
    ordered: list[tuple[str, str, str]] = []
    for position in range(max(len(group) for group in by_segment.values())):
        ordered.extend(group[position] for group in by_segment.values() if position < len(group))
    return ordered
