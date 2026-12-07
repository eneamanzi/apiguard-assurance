"""
src/external_tests/ext_test_1_5_tls_analysis.py

Test ext.1.5.testssl: the TLS handshake part of guarantee 1.5 (credentials
never travel on an insecure channel), scanned by testssl.sh.

The native test 1.5 covers the HTTP layer (a plain-HTTP request forced onto
HTTPS, the HSTS header). The TLS handshake itself -- protocol versions, cipher
suites, forward secrecy, the certificate chain, known TLS CVEs -- is a scanner's
job, and testssl.sh does it: we launch it, point it at the gateway's HTTPS
listener, and judge its findings (rule 11). We do
not reimplement the handshake.

One tool, not two: testssl.sh is installed by
install_tools.sh and is the most comprehensive on protocols, ciphers and
CVE-tagged weaknesses, so it is the single TLS analysis tool for this
guarantee.

Oracle (sub-test tls_configuration, `_ORACLE`):

    SSLv2, SSLv3, TLS 1.0 or TLS 1.1 offered (testssl.sh      VIOLATION/DEPRECATED_PROTOCOL  CERTAIN
      rates TLS 1.0/1.1 LOW, below the severities judged)
    HIGH / CRITICAL finding (weak cipher, known CVE,          VIOLATION/TLS_WEAKNESS         FIRM
      untrusted certificate chain), not about revocation
    a HIGH/CRITICAL finding that the certificate's            NOT_VERIFIABLE/                     -
      revocation cannot be checked (no OCSP/CRL): reported,     CERT_REVOCATION_NOT_CHECKABLE
      not failed (the normal state of an internal private-CA
      gateway, not a cleartext risk)
    WARN / MEDIUM finding                                     a note
    no weakness, and a FATAL entry says the scan did not      NOT_VERIFIABLE/SCAN_INCOMPLETE      -
      finish
    no weakness and no deprecated protocol in a finished      ENFORCED/NO_TLS_WEAKNESS            -
      scan
    the scan could not connect / timed out                    ERROR (base handles it)

The severity class is the oracle (rule 11: the tool's own judgement of the
target). testssl.sh rates what it finds instead of naming checks, so HIGH and
CRITICAL fail and WARN and MEDIUM become notes. The finding's id is read to
recognise an offered deprecated protocol, the certificate-revocation case
(reported, not failed), the tool's own scan problems and the
`security_headers` summary (test 6.2's question, left out). The severity is
printed in the finding's text as well. A TLS_WEAKNESS finding is FIRM: the tool
observed the weakness on the target, and we did not re-derive it ourselves; a
deprecated protocol is CERTAIN, a handshake that succeeded.

Dependency rule:
    Imports from: stdlib, structlog, src.connectors, src.core,
                  src.external_tests.base.
    Must never import from: tests/, config/, discovery/, report/, engine.py.
"""

from __future__ import annotations

from urllib.parse import urlsplit

import structlog

from src.connectors.base import BaseConnector, ConnectorResult
from src.connectors.testssl import TestsslConnector
from src.connectors.types import TlsFinding
from src.core.client import SecurityClient
from src.core.context import TargetContext, TestContext
from src.core.evidence import EvidenceStore
from src.core.models import (
    Confidence,
    Finding,
    InfoNote,
    Outcome,
    Reference,
    Standard,
    TestResult,
    TestStrategy,
)
from src.core.test_metadata import Effect, OracleCase, TestInfo
from src.external_tests.base import ExternalToolTest, ToolRun

log: structlog.BoundLogger = structlog.get_logger(__name__)

# The single sub-test.
_SUB_TLS: str = "tls_configuration"
_HTTPS: str = "https"

# testssl.sh severities that are a weakness of the target.
_FAIL_SEVERITIES: frozenset[str] = frozenset({"HIGH", "CRITICAL"})
# Severities surfaced as a note, not a violation.
_NOTE_SEVERITIES: frozenset[str] = frozenset({"WARN", "MEDIUM"})
# testssl.sh's entries about its own scan, not about the target: its OpenSSL
# lacks an engine (engine_problem, seen on every lab with the bundled binary),
# or a check could not be done (scanProblem). A FATAL entry is always one.
_SCAN_PROBLEM_IDS: frozenset[str] = frozenset({"engine_problem", "scanProblem"})
_FATAL: str = "FATAL"
# testssl.sh entries that answer another test's question (rule 10): its HTTP
# header summary is 6.2's (security headers), not a TLS property. Seen on the
# labs as MEDIUM with the text "--".
_OTHER_TESTS_IDS: frozenset[str] = frozenset({"security_headers"})
# Below these (OK, INFO, LOW) a finding is a positive or informational result
# and is not shown.

# A HIGH/CRITICAL finding whose id says the certificate's revocation status
# could not be checked (no OCSP/CRL). On an internal gateway with a private CA
# this is the normal state, not a cleartext-interception risk, so it is reported
# NOT_VERIFIABLE with a note instead of failing the test.
# testssl.sh rates a certificate that is valid but expires within its window HIGH (15 days for
# Let's Encrypt, otherwise 30), on these two entries, worded "expires < N days".
_EXPIRY_IDS: frozenset[str] = frozenset({"cert_expirationStatus", "cert_notAfter"})
_EXPIRES_SOON: str = "expires <"
_SOON_SEVERITY: str = "HIGH"
_REVOCATION_MARKERS: tuple[str, ...] = ("revocation",)

# API8:2023, not API2:2023: this test carries no credential and
# judges the gateway's TLS stack (protocol versions, cipher suites, forward
# secrecy, the certificate chain). Read on the source, API8 lists "Transport
# Layer Security (TLS) is missing" and "appropriate security hardening is
# missing across any part of the API stack", while API2's own list says nothing
# about the handshake: its "weak encryption keys" and "plain text passwords"
# are about the credentials themselves. The native test 1.5 keeps API2, and
# gains API8, because a credential exposed on a plain channel is both.
_REFERENCES: tuple[Reference, ...] = (
    Reference(standard=Standard.OWASP_API_TOP10, id="API8:2023"),
    Reference(standard=Standard.NIST_SP, id="800-52r2"),
    # ASVS v5.0.0 (read on the source): 12.1.1 only TLS 1.2 and 1.3, 12.1.2 the
    # recommended cipher suites, 12.2.2 publicly trusted certificates; RFC 8996
    # deprecates TLS 1.0 and 1.1 (MUST NOT be used).
    Reference(standard=Standard.ASVS, id="v5.0.0-12.1.1"),
    Reference(standard=Standard.ASVS, id="v5.0.0-12.1.2"),
    Reference(standard=Standard.ASVS, id="v5.0.0-12.2.2"),
    Reference(standard=Standard.RFC, id="8996"),
)
# The protocol versions no longer allowed, as testssl.sh names them. It rates an
# offered TLS 1.0 or 1.1 LOW ("offered (deprecated)"), below the severities
# judged, so an offered deprecated protocol is judged by its id instead.
_DEPRECATED_PROTOCOLS: frozenset[str] = frozenset({"SSLv2", "SSLv3", "TLS1", "TLS1_1"})
_OFFERED: str = "offered"

_ORACLE: tuple[OracleCase, ...] = (
    OracleCase(
        when="testssl.sh finds SSLv2, SSLv3, TLS 1.0 or TLS 1.1 offered (a handshake succeeded)",
        outcome=Outcome.VIOLATION,
        detail="DEPRECATED_PROTOCOL",
        confidence=Confidence.CERTAIN,
    ),
    OracleCase(
        when="testssl.sh rates a finding HIGH or CRITICAL (not about revocation, and not a valid "
        "certificate that expires soon)",
        outcome=Outcome.VIOLATION,
        detail="TLS_WEAKNESS",
        confidence=Confidence.FIRM,
    ),
    OracleCase(
        when="a HIGH or CRITICAL finding about revocation (no OCSP or CRL)",
        outcome=Outcome.NOT_VERIFIABLE,
        detail="CERT_REVOCATION_NOT_CHECKABLE",
    ),
    OracleCase(
        when="no weakness, and a FATAL entry says the scan did not finish",
        outcome=Outcome.NOT_VERIFIABLE,
        detail="SCAN_INCOMPLETE",
    ),
    OracleCase(
        when="no weakness and no deprecated protocol in a finished scan",
        outcome=Outcome.ENFORCED,
        detail="NO_TLS_WEAKNESS",
    ),
)


def _deprecated_offered(finding: TlsFinding) -> bool:
    """Whether a finding says a deprecated protocol version is offered."""
    identifier = str(finding.get("id", ""))
    text = str(finding.get("finding", "")).strip().lower()
    return identifier in _DEPRECATED_PROTOCOLS and text.startswith(_OFFERED)


def _is_revocation(finding: TlsFinding) -> bool:
    """True when a finding is about the certificate's revocation status."""
    identifier = str(finding.get("id", "")).lower()
    return any(marker in identifier for marker in _REVOCATION_MARKERS)


def _is_expiring(finding: TlsFinding) -> bool:
    """True when a HIGH finding says the certificate expires soon (a valid certificate today)."""
    identifier = str(finding.get("id", ""))
    text = str(finding.get("finding", "")).strip().lower()
    return (
        identifier in _EXPIRY_IDS
        and text.startswith(_EXPIRES_SOON)
        and _severity(finding) == _SOON_SEVERITY
    )


def _expiry_note(finding: TlsFinding) -> InfoNote:
    """The note on a certificate that expires soon: reported, not a weakness of the channel."""
    text = str(finding.get("finding", "")).strip()
    return InfoNote(
        title="Certificate expires soon",
        detail=(
            f"testssl.sh reported {finding.get('id', 'cert_expirationStatus')!r} ({text}): the "
            "certificate is valid today and expires within the scanner's window. This is "
            "reported, not failed: the channel is sound now, and an expired certificate (a "
            "CRITICAL finding) is a weakness. Renew it before it expires."
        ),
    )


def _severity(finding: TlsFinding) -> str:
    """The finding's severity in upper case, or '' when absent."""
    return str(finding.get("severity", "")).upper()


def _configured_authority_notes(target: TargetContext) -> list[InfoNote]:
    """
    Note that the certificate was judged trusting target.tls.ca_bundle too.

    Without it the tool judges the certificate as anyone on the Internet would;
    with it, as a client of the organisation that configured that authority. The
    reader must know which.

    Args:
        target: The run's TargetContext.

    Returns:
        One note when target.tls.ca_bundle is set, else none.
    """
    if target.tls_ca_bundle is None:
        return []
    return [
        InfoNote(
            title="Certificate trust established through the configured authority",
            detail=(
                f"The certificate chain was checked trusting target.tls.ca_bundle "
                f"({target.tls_ca_bundle.name}) in addition to the tool's own authorities. "
                "A certificate trusted only through it is not trusted by clients that do not "
                "have that authority (e.g. on the public Internet)."
            ),
        )
    ]


class ExtTest15TlsAnalysis(ExternalToolTest):
    """
    Test ext.1.5.testssl -- the TLS handshake of guarantee 1.5, via testssl.sh.

    The oracle is in the module docstring and on the test page.
    """

    info = TestInfo(
        id="ext.1.5.testssl",
        name="TLS Stack Analysis (testssl.sh)",
        priority=2,
        strategy=TestStrategy.BLACK_BOX,
        cwe="CWE-326",
        references=_REFERENCES,
        tags=("transport-security", "tls", "cipher-suite", "protocol-version"),
        tool="testssl",
        # A scan is hundreds of handshakes, malformed-handshake probes (Heartbleed, ROBOT) and
        # renegotiations: it can trip a connection limit or a ban, so it runs with the stress
        # tests (rule 7).
        effect=Effect.STRESSES_TARGET,
        sub_tests=(_SUB_TLS,),
        oracle=_ORACLE,
    )

    def _run(
        self,
        target: TargetContext,
        context: TestContext,
        client: SecurityClient,
        store: EvidenceStore,
    ) -> TestResult:
        """
        SKIP a plain-HTTP base URL: there is no TLS to scan (test 1.5 judges plain HTTP).
        """
        if urlsplit(target.endpoint_base_url()).scheme != _HTTPS:
            return self._skip(
                "The base URL is not https: there is no TLS to scan here; test 1.5 judges a "
                "plain-HTTP API."
            )
        return super()._run(target, context, client, store)

    def _build_connector(self) -> BaseConnector:
        """Instantiate a fresh TestsslConnector (no I/O)."""
        return TestsslConnector()

    def _invoke_connector(
        self,
        connector: BaseConnector,
        target: TargetContext,
        target_url: str,
        context: TestContext,
    ) -> ConnectorResult:
        """
        Run testssl.sh against the gateway's HTTPS listener.

        Args:
            connector:  The TestsslConnector (injected or freshly built).
            target:     The run's target (timeout, flags, ca_bundle).
            target_url: The HTTPS base URL (target.endpoint_base_url()).

        Returns:
            The connector's result (every finding, unfiltered).
        """
        del context  # this tool sends no credential
        # enabled=True guarantees timeout_seconds is set (Phase 1 validator); the
        # default flags are non-None.
        timeout_seconds: int = target.external_tools.testssl.timeout_seconds  # type: ignore[assignment]
        extra_flags: str = target.external_tools.testssl.extra_flags
        assert isinstance(connector, TestsslConnector)
        return connector.run(
            target_url=target_url,
            timeout_seconds=timeout_seconds,
            extra_flags=extra_flags,
            ca_bundle=target.tls_ca_bundle,
        )

    def _context_notes(self, target: TargetContext) -> list[InfoNote]:
        """State that certificate trust used the configured authority (target.tls.ca_bundle)."""
        return _configured_authority_notes(target)

    def _evaluate(self, result: ConnectorResult, run: ToolRun) -> TestResult:
        """
        Map testssl.sh's findings to the oracle and return the result.

        Args:
            result: The connector's result (raw_output['results']).
            run:    The evaluation context (artifact_ref for the findings' proof).

        Returns:
            self._finish() with the judgements and the notes.
        """
        findings: list[TlsFinding] = result.raw_output.get("results", [])
        notes: list[InfoNote] = []
        weaknesses = 0
        incomplete = False
        problems: list[str] = []
        for finding in findings:
            severity = _severity(finding)
            if str(finding.get("id", "")) in _OTHER_TESTS_IDS:
                continue
            if _is_scan_problem(finding):
                # The tool's own problem (its OpenSSL, a check it could not
                # finish), not the target's TLS. A FATAL one means
                # the scan did not finish.
                problems.append(f"{finding.get('id', 'unknown')} ({severity})")
                incomplete = incomplete or severity == _FATAL
                continue
            if _deprecated_offered(finding):
                self._record_deprecated(finding, run.artifact_ref)
                weaknesses += 1
                continue
            if severity in _FAIL_SEVERITIES:
                if _is_expiring(finding):
                    notes.append(_expiry_note(finding))
                elif _is_revocation(finding):
                    self._record_revocation(finding)
                    notes.append(_revocation_note(finding))
                else:
                    self._record_weakness(finding, run.artifact_ref)
                    weaknesses += 1
            elif severity in _NOTE_SEVERITIES:
                notes.append(_finding_note(finding))
        scan_problems = int(result.raw_output.get("scan_problems", 0) or 0)
        if problems or scan_problems:
            notes.append(_scan_problems_note(problems, scan_problems))
        if weaknesses == 0:
            if incomplete:
                # Nothing found in a scan that did not finish is not "no weakness".
                self._record(_SUB_TLS, Outcome.NOT_VERIFIABLE, "SCAN_INCOMPLETE")
            else:
                self._record(_SUB_TLS, Outcome.ENFORCED, "NO_TLS_WEAKNESS")
        return self._finish(notes=notes)

    def _record_weakness(self, finding: TlsFinding, artifact_ref: str) -> None:
        """
        Record one HIGH/CRITICAL finding as a VIOLATION.

        Args:
            finding:      The testssl.sh finding.
            artifact_ref: The evidence record of the tool's output.
        """
        identifier = str(finding.get("id", "unknown"))
        severity = _severity(finding)
        text = str(finding.get("finding", "")).strip()
        cve = str(finding.get("cve", "")).strip()
        cve_part = f" ({cve})" if cve else ""
        self._record(
            _SUB_TLS,
            Outcome.VIOLATION,
            "TLS_WEAKNESS",
            Finding(
                title=f"TLS weakness ({severity.lower()}): {identifier}",
                detail=(
                    f"testssl.sh reported {identifier} as {severity}{cve_part}: {text}. The TLS "
                    "configuration or certificate a client relies on to keep its credential "
                    "confidential falls short on this point, as rated by testssl.sh. Fix the "
                    "protocol, cipher, feature or certificate in the gateway's TLS configuration "
                    "(NIST SP 800-52 Rev.2, ASVS v5.0.0-12.1.1)."
                ),
                confidence=Confidence.FIRM,
                evidence_ref=artifact_ref,
            ),
        )

    def _record_deprecated(self, finding: TlsFinding, artifact_ref: str) -> None:
        """Record an offered deprecated protocol version as a VIOLATION (CERTAIN)."""
        identifier = str(finding.get("id", "unknown"))
        self._record(
            _SUB_TLS,
            Outcome.VIOLATION,
            "DEPRECATED_PROTOCOL",
            Finding(
                title=f"Deprecated TLS protocol offered: {identifier}",
                detail=(
                    f"testssl.sh completed a handshake with {identifier}, a protocol version that "
                    "must not be used (RFC 8996 for TLS 1.0 and 1.1; SSL long before): a client "
                    "or a man in the middle that downgrades the connection gets weaker "
                    "protection. Offer only TLS 1.2 and 1.3 at the gateway (ASVS "
                    "v5.0.0-12.1.1)."
                ),
                confidence=Confidence.CERTAIN,
                evidence_ref=artifact_ref,
            ),
        )

    def _record_revocation(self, finding: TlsFinding) -> None:
        """
        Record a revocation-check finding as NOT_VERIFIABLE (not a violation).

        Args:
            finding: The testssl.sh revocation finding.
        """
        del finding
        self._record(_SUB_TLS, Outcome.NOT_VERIFIABLE, "CERT_REVOCATION_NOT_CHECKABLE")


def _revocation_note(finding: TlsFinding) -> InfoNote:
    """The note explaining the revocation-check finding, reported but not failed."""
    text = str(finding.get("finding", "")).strip()
    return InfoNote(
        title="Certificate revocation could not be checked",
        detail=(
            f"testssl.sh reported {finding.get('id', 'cert_revocation')!r} ({text}): the "
            "certificate offers no revocation mechanism (OCSP or CRL). This is reported, not "
            "failed: it is the normal state of an internal gateway with a private CA, and it is "
            "not a cleartext-interception risk the way a weak protocol is. On a certificate "
            "rooted in a public CA, enable OCSP so a compromised certificate can be revoked."
        ),
    )


def _is_scan_problem(finding: TlsFinding) -> bool:
    """Whether a testssl.sh entry is about its own scan, not the target (_SCAN_PROBLEM_IDS)."""
    return str(finding.get("id", "")) in _SCAN_PROBLEM_IDS or _severity(finding) == _FATAL


def _scan_problems_note(problems: list[str], scan_problems: int) -> InfoNote:
    """The note on the problems of testssl.sh's own scan (not judged as the target's)."""
    named = f": {', '.join(problems)}" if problems else ""
    return InfoNote(
        title="testssl.sh met problems of its own during the scan",
        detail=(
            f"testssl.sh reported {scan_problems} error(s) or ambiguous result(s) (its exit "
            f"code){named}. They concern the tool and its scan (its OpenSSL, a check it could not "
            "finish), not the target's TLS: the details are in the tool's artifact."
        ),
    )


def _finding_note(finding: TlsFinding) -> InfoNote:
    """A note for a WARN/MEDIUM finding, surfaced for the analyst without failing."""
    identifier = str(finding.get("id", "unknown"))
    severity = _severity(finding)
    text = str(finding.get("finding", "")).strip()
    return InfoNote(
        title=f"TLS note ({severity.lower()}): {identifier}",
        detail=(
            f"testssl.sh reported {identifier} as {severity}: {text}. Reviewed by the analyst, "
            "not an automatic failure under the 1.5 oracle (NIST SP 800-52 Rev.2)."
        ),
    )
