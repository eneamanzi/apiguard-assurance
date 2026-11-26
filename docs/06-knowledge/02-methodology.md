# Methodology Framework

> **Audience:** analysts, contributors, readers of the research · **Status:** adapted from the thesis methodology
> (chapter 3), corrected against the tool · **Source of truth:** for the
> tool: `src/core/test_metadata.py` (`TestInfo`, `Need`), `src/core/models/enums.py` (`TestStrategy`)

The method behind the tool's checks: what a guarantee is, who the tester is, what a check may use, and how
guarantees are ranked. How the tool applies it (strategy labels, selection, verdicts):
[`architecture/assessment-model.md`](../04-architecture/03-assessment-model.md). The guarantees themselves, one by
one: the page of each test in [`tests/`](../05-tests/README.md), which states its guarantee; the three guarantees no
test checks are [below](#guarantees-without-a-test).

## Guarantees

The methodology does not start from attacks but from **security guarantees**: properties that an API exposed
through a gateway must hold, each one stated so that a test can confirm or refute it (for example "only
authenticated requests reach protected resources"). Every guarantee belongs to one of eight domains, named as the
reports name them (`DOMAIN_NAMES`, `src/report/builder.py`); the [test catalogue](../05-tests/README.md) lists the
tests of each.

<!-- [[[cog import generate_docs as g; cog.out(g.domain_names_table()) ]]] -->

| `domain` | `domain_name` |
|---|---|
| 0 | API Discovery and Inventory Management |
| 1 | Identity and Authentication |
| 2 | Authorization and Access Control |
| 3 | Data Integrity |
| 4 | Availability and Resilience |
| 5 | Visibility and Auditing |
| 6 | Configuration and Hardening |
| 7 | Business Logic and Sensitive Flows |

<!-- [[[end]]] -->

Each guarantee is stated on its test's page: section 1 says what it offers and how it is violated (the ways the
test checks), section 2 how the test checks them, each against an oracle (the source of truth it is judged by), and
the end of section 5 the other ways it can be violated, which the test does not check, with the reason.

## Knowledge and privilege gradient

The checks are not run from one position. The tester moves along a gradient of **knowledge and privilege**,
after the Black Box / Grey Box / White Box classification: what the tester has decides what a check may use, and
so which technique it can apply. Applying the wrong technique to a check gives false negatives (a weakness not
seen from where the check stands) or wasted effort (a long empirical test for something a configuration shows in
seconds).

| Strategy | The tester is | The check may use | So the technique is |
|---|---|---|---|
| Black box | an anonymous attacker probing the perimeter | the network and the OpenAPI specification | observing responses: status, headers, TLS |
| Grey box | an attacker holding legitimate credentials, or a malicious insider | in addition, one or two ordinary accounts, never the administrator | observing responses, also as an authenticated user |
| White box | a super user, or someone with internal access | in addition, the administrator account and the gateway's configuration | in addition, reading the configuration (configuration audit) |

Each strategy includes what the one above it has. A check is labelled with the least strategy that lets it run in
full. Two consequences:

- A check that only observes the effect of a configuration is not a configuration audit. Security headers (6.2)
  and transport security (1.5) are judged from the responses and the TLS handshake, which anyone outside can
  observe, so they are black box.
- A check that reads the gateway configuration, or acts as administrator, is white box whatever the guarantee's
  domain: timeouts (4.2), circuit breakers (4.3), request signing (3.3), credentials in the gateway configuration
  (6.4), revocation of a credential (1.4, which revokes the account's own credential through the request the operator
  configures for it).

**Why a configuration audit.** Where testing from outside is indirect, slow, or would need an elaborate attack to
show something the configuration states (a backend timeout, a circuit breaker threshold, an allowed signing
algorithm), reading the configuration is deterministic, reproducible and documentable: the same configuration
gives the same verdict, and the value read is the evidence.

In the tool: every test declares its strategy (`TestStrategy`) and its needs (`Need`, listed with the tests that
depend on each one in the [assessment model](../04-architecture/03-assessment-model.md#needs-what-the-configuration-must-hold)).
The strategy is the least access a test needs, not a limit on what it uses: a required need fixes the minimum
strategy the test must declare, an optional need does not raise it (`NEED_MINIMUM_STRATEGY`,
`src/core/test_metadata.py`). So five BLACK_BOX tests (0.1, 0.2, 4.1, 4.4, 6.4) also read the gateway when one is
configured ([assessment model](../04-architecture/03-assessment-model.md#strategies-knowledge-and-privilege-of-the-tester)).

## Prerequisites and effects on the target

Two further things are independent of the strategy:

- **Prerequisites on the target**: what the target must offer for the check to mean anything, such as an object
  each account owns, an operation that accepts a URL, a login whose credential can be revoked, session cookies. In
  the tool they are the test's needs, the prepared resources in `config.yaml`
  ([`resources`](../03-reference/01-configuration.md#resources)) and the parameters marked needed to run; what each test
  needs from a target, and what happens without it, is in
  [Test portability](../03-reference/06-compatibility.md#test-portability).
- **Effects on the target**: what a check creates, changes or leaves behind, which decides whether it may run in
  production or only in staging. Stated on each test page ([`tests/`](../05-tests/README.md), "Prerequisites and
  effects on the target").

## Priorities

A guarantee's priority says **how important it is**: how serious a violation is for an API in general. It does
not say how hard the check is to automate, nor which strategy it needs: a critical check can need credentials and a
configuration audit can be important.

The ranking follows the factors of the OWASP Risk Rating Methodology, which the OWASP API Security Top 10 2023 uses:
how easy the weakness is to exploit, how widespread and how detectable it is, and its technical impact. Like OWASP,
the priority leaves out the impact on a particular business, which only the organisation can judge.

| Priority | Importance | Typical guarantees |
|---|---|---|
| P0 Critical | the top risks of the OWASP API Security Top 10, and the perimeter controls every gateway must enforce before any authentication | inventory and deny-by-default, authentication required, rate limiting, SSRF |
| P1 High | business-critical controls: their violation exposes privileged operations or the service's availability | destructive operations, consistent authorization, object properties (excessive data exposure), timeouts, circuit breakers |
| P2 Medium | application logic and defence in depth: serious, but behind another control or limited in reach | input validation, error handling, information disclosure, service credentials |
| P3 Low | best practice and compliance: hardening whose absence weakens other controls rather than opening a flaw by itself | security headers, request signing beyond TLS, distributed sessions |

Each test declares its guarantee's priority (printed by `apiguard list-tests`); a guarantee without a test carries
the priority the method proposes for it, in its heading below.

<!-- [[[cog import generate_docs as g; cog.out(g.guarantee_priorities()) ]]] -->

| Priority | Guarantees |
|---|---|
| P0 | 0.1, 0.2, 0.3, 0.4, 1.1, 1.2, 1.3, 2.2, 4.1, 7.2 |
| P1 | 1.7, 2.1, 2.4, 2.5, 4.2, 4.3, 4.4, 5.1, 7.1, 7.3, 7.4 |
| P2 | 1.4, 1.5, 3.1, 6.1, 6.4 |
| P3 | 1.6, 3.3, 6.2 |

<!-- [[[end]]] -->

In the tool the priority orders the work and nothing else: `execution.min_priority` keeps the tests up to a
priority, and `execution.fail_fast` stops after the first P0 test that fails, errs or is inconclusive
([`assessment-model.md`](../04-architecture/03-assessment-model.md#fail-fast)). A Finding carries no severity: how
serious it is for the target's business is the analyst's judgement.

## Guarantees without a test

Three guarantees of the method have no test; none is planned, and each says which of its scenarios other tests
already cover.

### 2.3 Destructive operations require appropriate privileges `[P1 proposed, no test]`

**References:** OWASP API5:2023, OWASP ASVS 5.0.0 V8.2.1 and V8.1.1, NIST SP 800-53 Rev. 5 AC-6 (least privilege).

**Coverage by the tool.** No test declares this guarantee, but one of its two scenarios is already covered: delete by
a non-owner is the `delete` sub-test of [2.2](../05-tests/domain-2/2-2-object-level-authorization.md), where the
second account deletes the first account's object. Scope escalation is not covered and is not planned: it needs a
target that issues OAuth2 tokens with granular scopes and documents the scope each operation requires, which none of
the three labs does.

**Concept.** Operations with permanent effects (DELETE, PUT on critical resources, financial operations) require
OAuth2 scopes or roles higher than the corresponding read operations. Least privilege (NIST SP 800-53 AC-6) becomes
granular scopes: `read:posts` allows GET, `delete:posts` allows DELETE.

**Failure scenarios.**

- **Delete by a non-owner.** userA owns post 100; userB calls `DELETE /api/posts/100` and succeeds, because the API
  checks only authentication, not ownership.
- **Scope escalation.** An application obtains an OAuth token with `scope: read:profile` and uses it to call
  `DELETE /api/profile`, which should require `delete:profile`.

**Least access (proposed).** No test implements this guarantee yet, so the approach below is the methodology's proposal, not a declared strategy. Grey box: OAuth2 tokens with distinct granular scopes, at least two accounts
for the cross-ownership tests, and the documentation of the scopes each endpoint requires.

**Proposed check (no test implements it).**

- **Delete by a non-owner.** Expected `403 Forbidden`.
- **Operation with a read-only token.** A token with scope `read:posts` calling a DELETE. Expected `403` with an
  "insufficient scope" message.
- **Batch delete authorization.** `DELETE /api/posts?ids=1,2,3` where ID 2 belongs to another user. Expected: the whole
  operation fails (`403`) without deleting any of the IDs (transactional behaviour).

### 5.2 Anomalous security events trigger real-time alerts `[P2 proposed, no test]`

**References:** NIST SP 800-61 Rev. 3 §2.3, OWASP ASVS 5.0.0 V7.1.1, GDPR Article 33.

**Concept.** Security-critical events (brute force, object enumeration, rate limit hits, anomalous traffic spikes)
trigger active alerts to a SIEM or notification channels (PagerDuty, Slack) in real time (NIST SP 800-61 Rev. 3).
Effectiveness depends on the monitoring infrastructure and on the correlation rules, and is only partly checkable from
outside.

**Failure scenarios.**

- **Brute force undetected.** 10,000 password attempts in 10 minutes. Logs exist but no alert; the security team finds
  the breach weeks later.
- **Alert fatigue.** The system alerts on every single `401`; 1000 alerts a day, mostly false positives. The team
  ignores them and misses real events.

**Coverage by the tool.** No test declares this guarantee. Alerting lives in the SIEM or the notification channel,
which the tool cannot read from outside, and every check below needs an alert receiver the tool can observe, which
is not built and not planned. Two neighbours cover adjacent ground without answering the question:
[5.1](../05-tests/domain-5/5-1-request-logging-audit.md) checks that the gateway logs requests at all, and
[1.7](../05-tests/domain-1/1-7-authentication-resistance.md) that repeated failed authentications are limited.
Neither says whether anyone is alerted: verify the alerting rules by hand on the gateway or the SIEM.

**Least access (proposed).** White box: read access to the alert rules (SIEM, Grafana Alert Manager, CloudWatch
alarms) to check thresholds and correlation logic; for the behavioural tests, a webhook endpoint or notification
channel in the test environment to receive the alerts and check their latency and content.

**Proposed check (no test implements it).**

- **Brute-force alert.** 20 login failures in 60 s. Expected: an alert within 10 s of the last failure (via a webhook
  receiver or a log pattern, ASVS V16.3).
- **Alert deduplication.** The same event triggered 10 times. Expected: one alert with an aggregated counter, not 10
  separate ones (prevents spam).
- **Alert threshold verification.** With a configured threshold of 5 failures: 4 failures give no alert, 5 trigger it.
  This checks that the declared threshold matches the real behaviour.

### 6.3 The gateway configuration is hardened against layer-7 exploits `[P1 proposed, no test]`

**References:** OWASP API8:2023, OWASP ASVS 5.0.0 V14.2.1 and V14.5.3, RFC 9110 §9.3, CWE-444 (HTTP request smuggling),
NIST SP 800-204 §4.5.1.

**Coverage by the tool.** No test declares this guarantee, but two of its three scenarios are already covered: the
CORS wildcard with credentials is the `cors_not_wildcard` sub-test of
[6.2](../05-tests/domain-6/6-2-security-headers-audit.md), and the layer-7 timeouts are audited by
[4.2](../05-tests/domain-4/4-2-timeout-config-audit.md) on the gateway's connect, read and write values (the separate
header and body timeouts this guarantee asks for are not parameters Kong exposes). Request smuggling is the part left
out, and it is not planned: a CL.TE / TE.CL probe needs a raw-socket connector, since `httpx` refuses to send
`Content-Length` and `Transfer-Encoding` together by design.

**Concept.** The gateway adds an HTTP parsing layer that, if weakly configured, becomes an attack surface for HTTP
request smuggling (CWE-444) and slow-connection denial of service. Smuggling exploits discrepancies between the
gateway's parsing (frontend) and the backend's: `Content-Length` and `Transfer-Encoding: chunked` present together
violate RFC 9110, but different parsers give precedence to one or the other. A hardened gateway rejects ambiguous
headers, normalises paths before applying policies, and applies aggressive layer-7 timeouts (header timeout at most
10 s, body timeout at most 30 s) against slow-connection attacks.

**Failure scenarios.**

- **Frontend/backend desynchronisation.** The gateway uses `Content-Length` and the backend `Transfer-Encoding`: a
  request the gateway reads as one (valid and authenticated) is read by the backend as two, and the second never
  passed through the gateway's authentication checks.
- **Slow connections via long header parsing.** With a 60 s header timeout (an insecure default), thousands of
  connections with partial headers saturate the connection pool for 60 s each.
- **CORS wildcard with credentials.** `Access-Control-Allow-Origin: *` combined with
  `Access-Control-Allow-Credentials: true` violates the CORS specification and may enable cross-origin exfiltration on
  legacy browsers.

**Least access (proposed).** No test implements this guarantee yet, so the approach below is the methodology's proposal, not a declared strategy. Mixed grey box and white box: the smuggling and CORS tests need only
network connectivity (grey box); the timeout and plugin tests need read access to the gateway configuration through
the Admin API or files (white box). The CORS test with browser automation needs a controlled test environment.

**Proposed check (no test implements it).**

- **Request smuggling, empirical test.** A request carrying both framing headers. Expected: `400 Bad Request` for
  ambiguous headers (RFC 9110, ASVS V14.5.3); the gateway must not forward it to the backend.
- **[audit] Layer-7 timeouts.** In the gateway configuration (Nginx `client_header_timeout`, `client_body_timeout`;
  Kong `client_header_timeout`; HAProxy `timeout http-request`): header timeout at most 10 s, body timeout at most 30
  s; higher defaults (often 60 s) must be reduced explicitly.
- **[audit] Plugin source and versioning.** List the installed gateway plugins through the Admin API; for each, check
  the provenance from an official repository, version pinning in the configuration, and the absence of high-severity
  CVEs in the vendor's advisories (ASVS V14.2.1).
- **CORS strict enforcement, empirical test.** `Access-Control-Allow-Origin` is a specific allow-list of domains, not
  `*`; with `Access-Control-Allow-Credentials: true` the wildcard violates the CORS specification and is reported as
  critical.
- **Path normalisation and method override, empirical test.** Path variants (double slash, traversal, URL encoding) on
  a protected endpoint without a token: all give `403`, the policy applied after normalisation. If the gateway
  supports `X-HTTP-Method-Override`, the method it recognises must be consistent between gateway and backend.

## Sources

OWASP API Security Top 10 2023, its risk rating
([API Security Risks](https://api-security.owasp.org/editions/2023/en/0x10-api-security-risks)) and the
[OWASP Risk Rating Methodology](https://owasp.org/www-community/OWASP_Risk_Rating_Methodology); OWASP ASVS 5.0.0;
NIST SP 800-204 and 800-204A; NIST SP 800-63B-4; RFC 7519, RFC 8725, RFC 9110.
