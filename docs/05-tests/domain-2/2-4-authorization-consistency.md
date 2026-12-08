# 2.4 Authorization Consistency

> **Audience:** analysts, contributors · **Source of truth:**
> [`src/tests/domain_2/test_2_4_authorization_consistency.py`](../../../src/tests/domain_2/test_2_4_authorization_consistency.py), [`src/discovery/derivation.py`](../../../src/discovery/derivation.py)

<!-- [[[cog import generate_docs as g; cog.out(g.test_header("2.4", page=cog.inFile)) ]]] -->

|  |  |
|---|---|
| Test ID | `2.4` |
| Name | Authorization Consistency |
| Domain | 2 - Authorization and Access Control |
| Priority / strategy | P1 / BLACK_BOX |
| Effect | READ_ONLY |
| CWE | CWE-285 |
| Standards | `OWASP API9:2023`, `OWASP API8:2023`, `OWASP ASVS v5.0.0-6.3.4`, `CWE-288`, `NIST SP 800-53r5, Section 3.1` |
| Tags | `authorization`, `consistency` |
| Prerequisites | none |
| Needs | - |
| Parameters | none |

<!-- [[[end]]] -->

**Same group:** tests `2.1`, `2.2`, `2.5` (authorization).

## 1. Guarantee

An older or alternative version of an operation enforces the same access control as the documented one; this test
checks its authentication requirement (a sibling that drops only a role check is in section 5). A PASS
promises that no version sibling served, without a credential, a request the documented operation refuses. The
threat (OWASP API8:2023, API9:2023) is a versioning drift. ASVS v5.0.0-6.3.4 (no undocumented authentication pathway;
the controls enforced consistently on every pathway).

**How it is violated.**

- **Version without authentication.** `GET /api/v2/users/{id}` requires a credential; an older or newer
  `GET /api/v3/users/{id}`, still deployed and not documented, serves the same request without one: the attacker
  bypasses authentication by changing the version (CWE-288).

## 2. Test

### 2.1 Sub-tests

| Sub-test | What it verifies |
|---|---|
| `version_sibling_consistent` | **Version without authentication**: each documented safe operation and its version siblings (the undocumented majors next to the documented ones), sent the same request without a credential and told apart from a random path under the sibling's version |

### 2.2 Preconditions and reference responses

The attack surface must be present. The reference is the documented operation itself: the same unauthenticated
request is sent to it and to the sibling, so the violation is proven by contrast (the documented one refuses, the
sibling serves) rather than by the heuristic alone.

### 2.3 Probes

For each version candidate, its siblings are probed first, in order, and the documented operation of each sibling
that answers `404`: when three siblings answer `404` while their documented operation does not (or, with fewer such
pairs, every sibling answers `404`), and no sibling answered otherwise, the version is taken as absent, one
`NOT_APPLICABLE` instead of a probe per endpoint (one `404` could be one operation the version lacks, not the
version). Where the version exists, each safe operation is compared: the documented path without a credential, then
the sibling without a credential; a documented path served without a credential is `DOCUMENTED_NOT_PROTECTED`. Safe
methods only. READ_ONLY.

## 3. Oracle (`version_sibling_consistent`)

<!-- [[[cog import generate_docs as g; cog.out(g.oracle_table("2.4")) ]]] -->

| Case | Outcome / detail | Confidence |
|---|---|---|
| the documented operation refuses an anonymous request and its version sibling serves it (`2xx`), unlike a random path under that version: it assumes the sibling is the same operation in another version | `VIOLATION/VERSION_DROPS_AUTH` | FIRM |
| the same, the random path's answer unreliable: it also assumes the sibling is not a catch-all | `VIOLATION/VERSION_DROPS_AUTH` | TENTATIVE |
| the sibling is served exactly as a random path under its version (a catch-all) | `NOT_VERIFIABLE/SERVED_LIKE_UNKNOWN` | - |
| both refuse, and a random path under the sibling's version is not refused alike | `ENFORCED/SIBLING_REFUSED` | - |
| the sibling is refused exactly as a random path under its version | `NOT_VERIFIABLE/REFUSED_BEFORE_ROUTING` | - |
| the sibling is refused and a random path under its version answers unstably | `NOT_VERIFIABLE/CALIBRATION_UNSTABLE` | - |
| the documented operation answers neither `2xx` nor a refusal (`404`, ...) | `NOT_VERIFIABLE/DOCUMENTED_NOT_JUDGEABLE` | - |
| the sibling's answer is `REDIRECT` | `NOT_VERIFIABLE/REDIRECT` | - |
| the sibling's answer is `METHOD_NOT_ALLOWED` | `NOT_VERIFIABLE/METHOD_NOT_ALLOWED` | - |
| the sibling's answer is `INVALID_REQUEST` | `NOT_VERIFIABLE/INVALID_REQUEST` | - |
| the sibling's answer is `OTHER` | `NOT_VERIFIABLE/OTHER` | - |
| the documented operation is served without a credential | `NOT_APPLICABLE/DOCUMENTED_NOT_PROTECTED` | - |
| the sibling answers `404` | `NOT_APPLICABLE/SIBLING_ABSENT` | - |
| up to three siblings answer `404` while their documented operation does not, and none answers otherwise | `NOT_APPLICABLE/VERSION_ABSENT` | - |
| no safe operation has a version sibling | `NOT_APPLICABLE/NO_VERSION_SIBLING` | - |

<!-- [[[end]]] -->

<!-- [[[cog import generate_docs as g; cog.out(g.uninformative_answers("2.4", page=cog.inFile)) ]]] -->

The answers that say nothing about the guarantee by themselves, one rule for every test ([assessment model](../../04-architecture/03-assessment-model.md#answers-that-say-nothing-about-the-guarantee)), generated from the code:

| Answer | Sub-tests | Outcome / detail |
|---|---|---|
| `UPSTREAM_UNAVAILABLE` | every sub-test | `NOT_VERIFIABLE/UPSTREAM_UNAVAILABLE` |
| `RATE_LIMITED` | every sub-test | `NOT_VERIFIABLE/RATE_LIMITED` |
| `SERVER_ERROR` | every sub-test | `NOT_VERIFIABLE/SERVER_ERROR` |
| `NO_RESPONSE` | every sub-test | `NOT_VERIFIABLE/NO_RESPONSE` |

<!-- [[[end]]] -->

## 4. Validation

### 4.1 Oracle cases

<!-- [[[cog import generate_docs as g; cog.out(g.oracle_validation("2.4", page=cog.inFile)) ]]] -->

Every case of the oracle, produced on a lab and judged by the code: E1, [oracle validation](../../../experiments/README.md), campaign at commit `200ba46`. 19 of 19 produced cases gave the declared outcome; 0 no lab can produce.

| Case | Lab, how it is produced | Result |
|---|---|---|
| `version_sibling_consistent/VIOLATION/VERSION_DROPS_AUTH/FIRM` | forgejo-kong: the v2 forwarding to v1, and a temporary route GET ~/api/v2/user$ answering 200 without a credential while GET /api/v1/user refuses 401 and a random path under /api/v2 gets Forgejo's 404 | OK |
| `version_sibling_consistent/VIOLATION/VERSION_DROPS_AUTH/TENTATIVE` | forgejo-kong: the same served GET ~/api/v2/user$, with a route answering the random probe names (zqxv + hex) 404 with one of two body shapes in turn, so the random path under /api/v2 is unreliable | OK |
| `version_sibling_consistent/NOT_VERIFIABLE/SERVED_LIKE_UNKNOWN` | forgejo-kong: a temporary prefix route /api/v2 answering 200 with one fixed body to every request, so each sibling is served exactly as a random path under /api/v2 | OK |
| `version_sibling_consistent/ENFORCED/SIBLING_REFUSED` | forgejo-kong: the v2 forwarding to v1 (a service url http://forgejo-upstream/api/v1, route /api/v2, strip_path true): the v2 siblings refuse 401 like v1, while a random path under /api/v2 gets Forgejo's 404 | OK |
| `version_sibling_consistent/NOT_VERIFIABLE/REFUSED_BEFORE_ROUTING` | crapi-kong: the lab as built: the v1 and v3 siblings of the protected identity operations answer 401 exactly as a random path under /identity/api/v1/ and /v3/ | OK |
| `version_sibling_consistent/NOT_VERIFIABLE/CALIBRATION_UNSTABLE` | forgejo-kong: the v2 forwarding to v1, and a route matching the random probe names (zqxv + hex) answering 404 with one of two body shapes in turn | OK |
| `version_sibling_consistent/NOT_VERIFIABLE/DOCUMENTED_NOT_JUDGEABLE` | crapi-kong: the lab as built: the two community operations answer 404 with the seeded identifiers | OK |
| `version_sibling_consistent/NOT_VERIFIABLE/REDIRECT` | forgejo-kong: the v2 forwarding to v1, and a route GET ~/api/v2/user/repos$ answering 302 to https://localhost:8443/ itself (GET /api/v1/user/repos refuses 401) | OK |
| `version_sibling_consistent/NOT_VERIFIABLE/METHOD_NOT_ALLOWED` | forgejo-kong: the v2 forwarding to v1, and a route GET ~/api/v2/user/repos$ answering 405 itself | OK |
| `version_sibling_consistent/NOT_VERIFIABLE/INVALID_REQUEST` | forgejo-kong: the v2 forwarding to v1, and a route GET ~/api/v2/user/repos$ answering 400 itself | OK |
| `version_sibling_consistent/NOT_VERIFIABLE/OTHER` | forgejo-kong: the v2 forwarding to v1, and a route GET ~/api/v2/user/repos$ answering 418 itself (OTHER in response_category.py) | OK |
| `version_sibling_consistent/NOT_APPLICABLE/DOCUMENTED_NOT_PROTECTED` | forgejo-kong: the v2 forwarding to v1: the documented reads Forgejo serves without a credential | OK |
| `version_sibling_consistent/NOT_APPLICABLE/SIBLING_ABSENT` | forgejo-kong: the v2 forwarding to v1, and a route GET ~/api/v2/user/repos$ answering 404 itself | OK |
| `version_sibling_consistent/NOT_APPLICABLE/VERSION_ABSENT` | forgejo-kong: the lab as built: Forgejo documents only /api/v1, and three /api/v2 siblings answer 404 while their v1 operation does not | OK |
| `version_sibling_consistent/NOT_APPLICABLE/NO_VERSION_SIBLING` | forgejo-kong: the run reads a copy of Forgejo's specification with basePath /api/vlatest, so no documented path has a version segment and no sibling is derived | OK |
| `*/NOT_VERIFIABLE/UPSTREAM_UNAVAILABLE` | forgejo-kong: the forgejo container stopped (the specification read from a copy taken before): Kong answers 502/503 to the documented operations | OK |
| `*/NOT_VERIFIABLE/RATE_LIMITED` | forgejo-kong: the v2 forwarding to v1, and a route GET ~/api/v2/user/repos$ answering 429 itself | OK |
| `*/NOT_VERIFIABLE/SERVER_ERROR` | forgejo-kong: the v2 forwarding to v1, and a route GET ~/api/v2/user/repos$ answering 500 itself | OK |
| `*/NOT_VERIFIABLE/NO_RESPONSE` | forgejo-kong: the v2 forwarding to v1, and a route GET ~/api/v2/user/repos$ sleeping 7 s, past the run's read timeout of 5 s | OK |

<!-- [[[end]]] -->

### 4.2 Results on the labs

<!-- [[[cog import generate_docs as g; cog.out(g.lab_results("2.4", page=cog.inFile)) ]]] -->

Each lab as built, reset, every test run (the first of the runs): E2, [complete run](../../../experiments/README.md), campaign at commit `200ba46`. After each finding, where its fix goes: the service, the gateway, the service or the gateway, or the specification; set aside when it depends on where the tool runs from (not counted).

| Lab | Status | Findings (where each comes from), or why |
|---|---|---|
| forgejo-kong | SKIP | Nothing the test applies to: 1 not applicable. |
| crapi-kong | INCONCLUSIVE | 10 not verifiable, 2 not applicable. |
| forgejo-apisix | SKIP | Nothing the test applies to: 1 not applicable. |

<!-- [[[end]]] -->

## 5. Limitations

- The siblings are the version candidates of the Phase-2 rule `version_siblings`: the majors from 1 to the highest
  documented plus one that are not documented, written `v<major>`. A version named otherwise (`beta`, `internal`, a
  minor version) is not tried. A version carried elsewhere than a path segment (a header such as `Api-Version`, a
  query parameter, a media type `application/vnd.example.v2+json`, a host `v1.api.example.com`) is not tried either,
  and two documented versions of one operation are not compared with each other.
- A sibling that needs a path parameter the seed does not supply may answer `404` and read as absent.
- **Partial version.** A version is taken as absent when three siblings with an informative documented answer answer
  `404` while their documented operation does not. The siblings are taken one per first path segment after the
  version, then the next of each segment (the specification's order inside a segment): a version that keeps only
  some operations is missed when none of them is among those probed, and its other siblings are not probed.

Other ways the guarantee can be violated, not verified here:

- **Versioning inconsistency.** `GET /api/v1/users/{id}` requires the admin role; `GET /api/v2/users/{id}` checks
  the credential but forgets the role: the comparison is unauthenticated, so a sibling that drops only a role check
  is not seen (test `2.1` asks it of documented privileged paths only).
- **Unsafe method on a version sibling.** A sibling's write that drops the check: only safe methods are sent.
- **Alternate format.** `/api/users.json` requires authentication, `/api/users.xml` returns the same data without
  it: no rule derives format variants from the specification.
- **Alias endpoint.** `/api/me` is protected, the alias `/api/current-user` returning the same data is not: no rule
  derives aliases from the specification.
- **GraphQL against REST.** The REST operation requires authentication, a GraphQL endpoint exposes the same data
  without it: no GraphQL endpoint is read or derived.

## 6. Sources

- OWASP API8:2023 Security Misconfiguration: https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/
- OWASP API9:2023 Improper Inventory Management: https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/
- OWASP ASVS v5.0.0-6.3.4 (no undocumented authentication pathway, controls enforced consistently): https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md
- NIST SP 800-53 Rev.5 AC-3 (access enforcement): https://csrc.nist.gov/projects/cprt/catalog#/cprt/framework/version/SP_800_53_5_1_1/home
- CWE-285 Improper Authorization: https://cwe.mitre.org/data/definitions/285.html
- CWE-288 Authentication Bypass Using an Alternate Path or Channel: https://cwe.mitre.org/data/definitions/288.html

## 7. Inputs

The version siblings derived in Phase 2 (`version_siblings`: the undocumented API versions next to the documented
ones). For each documented safe-method operation, the sibling path is built by swapping its version
segment. No configuration, no credential.

## 8. Outcomes

SKIP when no documented safe operation has a version sibling, and when every candidate version the specification
suggests is absent from the target: in that second case the test adds the note "No second version to compare",
naming the candidate it probed, so the SKIP is not silent. Otherwise FAIL on a version that drops the check, PASS
when every existing sibling enforces the same policy (partial when other pairs stayed not verifiable), INCONCLUSIVE
when no pair could be judged (every sibling refused or served like a random path under its version, or the
documented operation not judgeable).

## 9. Findings

<!-- [[[cog import generate_docs as g; cog.out(g.finding_titles("2.4")) ]]] -->

- "Version sibling drops the authorization check: <method> <sib_path>"

<!-- [[[end]]] -->

`evidence_ref` the sibling's answer; `supporting_refs` the documented operation's refusal and, when the calibration
is reliable (FIRM, else TENTATIVE), the answer of the random path under the version.

## 10. Effects on the target

`READ_ONLY`: unauthenticated safe requests, nothing changed.

## 11. Per gateway

Independent of the adapter: a version drift is usually a duplicate or misaligned gateway route; the probe observes
it from outside.

## 12. Configuration

None. The siblings are derived; the configuration adds nothing here.

## 13. Remediation

Apply one authorization policy to every version of an operation, or retire the undocumented versions; a gateway
route for an old version must carry the same auth plugin as the current one (ASVS v5.0.0-6.3.4).
