# 1.4 Credential Revocation

> **Audience:** analysts, contributors · **Source of truth:**
> [`src/tests/domain_1/test_1_4_credential_revocation.py`](../../../src/tests/domain_1/test_1_4_credential_revocation.py), [`src/tests/helpers/anchor.py`](../../../src/tests/helpers/anchor.py)

<!-- [[[cog import generate_docs as g; cog.out(g.test_header("1.4", page=cog.inFile)) ]]] -->

|  |  |
|---|---|
| Test ID | `1.4` |
| Name | Credential Revocation |
| Domain | 1 - Identity and Authentication |
| Priority / strategy | P2 / WHITE_BOX |
| Effect | CHANGES_DATA |
| CWE | CWE-613 |
| Standards | `OWASP API2:2023`, `RFC 7009`, `OWASP ASVS v5.0.0-7.4.1` |
| Tags | `authentication`, `credential-lifecycle` |
| Prerequisites | none |
| Needs | `USER_ACCOUNT`, `REVOCABLE_LOGIN` |
| Parameters | none |

<!-- [[[end]]] -->

**Same group:** tests `1.2` and `1.3`.

## 1. Guarantee

A credential that has been revoked is refused. A target that keeps the guarantee invalidates the credential at the
server when it is revoked (a deleted token, a logout), so the act meant to end it ends it.

A PASS promises that a credential revoked through the login's own mechanism was refused afterwards. It promises
nothing about a credential that is merely invalid (`1.2`) or expired (`1.3`), and nothing about revocation by a
password change, which is not tested.

**How it is violated.**

- **Revocation acknowledged but not enforced.** The API answers the deletion of a token or a logout with success,
  but the credential keeps working: the user believes the session ended, and a stolen token keeps its access. A
  stateless JWT whose declared logout or delete request does nothing at the verifier is this case.

## 2. Test

### 2.1 Sub-tests

| Sub-test | What it verifies |
|---|---|
| `rejected_after_revocation` | **Revocation acknowledged but not enforced**: a credential created through the configured login, accepted at the anchor, revoked by the login resource's delete request (confirmed `2xx`), sent again at once |

### 2.2 Preconditions and reference responses

- the revocation capability: without it the test SKIPs (crAPI's stateless JWT has no logout);
- the anchor: without a genuinely protected read the test is `NOT_VERIFIABLE/NO_WORKING_ANCHOR`;
- the credential is confirmed to work at the anchor **before** revocation, so that "refused after revocation" is
  read against "accepted before it".

### 2.3 Probes

Create a credential through the configured login; confirm it answers 2xx at the anchor; revoke it (the login
method's delete request) and confirm the target accepted the revocation; send the revoked credential to the anchor
again. One created credential, revoked and cleaned up.

## 3. Oracle

<!-- [[[cog import generate_docs as g; cog.out(g.oracle_table("1.4")) ]]] -->

| Case | Outcome / detail | Confidence |
|---|---|---|
| the revoked credential is refused (`400`, `401`, `403`) at the anchor | `ENFORCED/REFUSED_AFTER_REVOCATION` | - |
| it is served (`2xx`) with the answer it got before revocation | `VIOLATION/ACCEPTED_AFTER_REVOCATION` | CERTAIN |
| it is served with another answer (a `200` may carry an error) | `VIOLATION/ACCEPTED_AFTER_REVOCATION` | FIRM |
| it gets another answer (a redirect, `404`, ...) | `NOT_VERIFIABLE/NOT_A_REFUSAL` | - |
| no documented read accepts the new credential and refuses no credential | `NOT_VERIFIABLE/NO_WORKING_ANCHOR` | - |
| the delete request of the credential did not answer `2xx` | `NOT_VERIFIABLE/REVOCATION_NOT_CONFIRMED` | - |

<!-- [[[end]]] -->

<!-- [[[cog import generate_docs as g; cog.out(g.uninformative_answers("1.4", page=cog.inFile)) ]]] -->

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

<!-- [[[cog import generate_docs as g; cog.out(g.oracle_validation("1.4", page=cog.inFile)) ]]] -->

Every case of the oracle, produced on a lab and judged by the code: E1, [oracle validation](../../../experiments/README.md), campaign at commit `200ba46`. 10 of 10 produced cases gave the declared outcome; 0 no lab can produce.

| Case | Lab, how it is produced | Result |
|---|---|---|
| `rejected_after_revocation/ENFORCED/REFUSED_AFTER_REVOCATION` | forgejo-kong: the lab as built: a token is created, accepted at the anchor GET /api/v1/user, deleted (204), and refused 401 when reused | OK |
| `rejected_after_revocation/VIOLATION/ACCEPTED_AFTER_REVOCATION/CERTAIN` | forgejo-kong: a temporary route GET ~/api/v1/user$ answers 200 {login: user-a} to any request with an Authorization header and 401 without: the deleted token gets the answer it got before revocation | OK |
| `rejected_after_revocation/VIOLATION/ACCEPTED_AFTER_REVOCATION/FIRM` | forgejo-kong: a temporary route GET ~/api/v1/user$ passes the two anchor reads (with and without the credential) to Forgejo and answers the reuse of the deleted token 200 with a JSON body of another shape | OK |
| `rejected_after_revocation/NOT_VERIFIABLE/NOT_A_REFUSAL` | forgejo-kong: the same counter route answering the reuse of the deleted token 404 | OK |
| `rejected_after_revocation/NOT_VERIFIABLE/NO_WORKING_ANCHOR` | forgejo-kong: the run reads a local copy of Forgejo's specification with its global security set to [], so no documented read requires authentication and none is a candidate anchor | OK |
| `rejected_after_revocation/NOT_VERIFIABLE/REVOCATION_NOT_CONFIRMED` | forgejo-kong: a temporary route DELETE ~/api/v1/users/[^/]+/tokens/[^/]+$ answers the first token deletion (the test's revocation) 404 itself; the teardown deletions pass to Forgejo, so no token is left behind | OK |
| `*/NOT_VERIFIABLE/UPSTREAM_UNAVAILABLE` | forgejo-kong: a temporary route GET ~/api/v1/user$ passes the two anchor reads to Forgejo and answers the reuse of the deleted token 503 | OK |
| `*/NOT_VERIFIABLE/RATE_LIMITED` | forgejo-kong: the same counter route answering the reuse 429 | OK |
| `*/NOT_VERIFIABLE/SERVER_ERROR` | forgejo-kong: the same counter route answering the reuse 500 | OK |
| `*/NOT_VERIFIABLE/NO_RESPONSE` | forgejo-kong: the same counter route sleeping 7 s on the reuse before proxying, with the run's read timeout at 5 s | OK |

<!-- [[[end]]] -->

### 4.2 Results on the labs

<!-- [[[cog import generate_docs as g; cog.out(g.lab_results("1.4", page=cog.inFile)) ]]] -->

Each lab as built, reset, every test run (the first of the runs): E2, [complete run](../../../experiments/README.md), campaign at commit `200ba46`. After each finding, where its fix goes: the service, the gateway, the service or the gateway, or the specification; set aside when it depends on where the tool runs from (not counted).

| Lab | Status | Findings (where each comes from), or why |
|---|---|---|
| forgejo-kong | PASS | 1 enforced. |
| crapi-kong | SKIP | Needs REVOCABLE_LOGIN: the authentication method cannot revoke a credential (auth_type login with a login resource that has a delete request can). |
| forgejo-apisix | PASS | 1 enforced. |

<!-- [[[end]]] -->

## 5. Limitations

- Only revocation by the login resource's delete request is tested (Forgejo's token deletion); revocation by a
  password change is not tested. A logout that ends the credential it carries in its own `Authorization` header is
  not supported: the delete request authenticates as the role (its configured credential, HTTP Basic, or nothing)
  and can name the credential being revoked only through a placeholder in its path or body.
- The revoked credential is sent again to one endpoint, the anchor.
- A stateless JWT with no revocation endpoint is SKIP, not a finding: the guarantee is about what revocation does,
  and there is no revocation to exercise.

Other ways the guarantee can be violated, not verified here:

- **No revocation mechanism.** The API validates only signature and expiry and offers no way to revoke a token, so
  after a compromise the token stays valid until its `exp`: the test SKIPs (`Need.REVOCABLE_LOGIN` not met), since
  there is no revocation to exercise.
- **Credential survives a password change.** Changing the password does not invalidate the tokens issued before
  it, so the change a user makes after a compromise does not lock the attacker out: no configuration describes a
  password change, and revocation is only the login resource's delete request.
- **Race condition in replication.** The revocation reaches one node of the store before the others, and in the
  window a request to a node not yet updated is accepted: the credential is reused once, right after the
  revocation, against one entry point, so a lagging replica would be hit only by chance.
- **Concurrent revocations lost.** Simultaneous revocations of the same token race in the store and leave it valid:
  no concurrent revocation is sent.
- **Revocation enforced on one service only.** The revoked credential is refused by the service behind the anchor
  but accepted by another route that validates it by itself (the signature only, or a cache): the reuse is sent to
  the anchor alone.
- **Credential survives account deactivation.** A disabled or deleted account keeps its active tokens
  (ASVS v5.0.0-7.4.2): no configuration describes disabling an account.
- **Refresh token not revoked.** After the revocation a refresh token still mints access tokens (RFC 7009): only the
  login credential itself is reused.

## 6. Sources

- OWASP API2:2023 Broken Authentication: https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/
- RFC 7009 (OAuth 2.0 Token Revocation): https://www.rfc-editor.org/rfc/rfc7009.html
- OWASP ASVS v5.0.0-7.4.1 (termination disallows further use): https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x16-V7-Session-Management.md
- CWE-613 Insufficient Session Expiration: https://cwe.mitre.org/data/definitions/613.html

## 7. Inputs

The login method's own revocation capability (`Need.REVOCABLE_LOGIN`: `auth_type: login` with a login resource
that has a delete request). An **anchor**: a documented read that answers 2xx with the credential and is refused (401 or 403)
without it (`src/tests/helpers/anchor.py`), so that a refusal after revocation is about the revocation and not
about a public endpoint. No configuration parameter: the protected endpoint is derived.

## 8. Outcomes

SKIP when the login cannot revoke a credential or no placement is configured. INCONCLUSIVE when no anchor is
found, the revocation is not confirmed, or the reuse gets no refusal or acceptance. Otherwise FAIL when the revoked
credential is accepted, PASS when it is refused.

## 9. Findings

<!-- [[[cog import generate_docs as g; cog.out(g.finding_titles("1.4")) ]]] -->

- "Revoked credential still accepted: <method> <path>"

<!-- [[[end]]] -->

`evidence_ref` the reuse; `supporting_refs` the anchor accepted before revocation, refused without a credential, and the revocation.

## 10. Effects on the target

`CHANGES_DATA`: the test creates a credential and revokes it, both through the configured login, and cleans up. The
run order puts it after the read-only tests (rule 7).

## 11. Per gateway

The test is the same on every gateway. Where the revocation is enforced depends on the deployment: by the
application (Forgejo deletes the token), or by a gateway that validates the token itself, whose introspection cache
can keep a revoked token valid until it expires; the reuse through the gateway sees both.

## 12. Configuration

None: the anchor is derived.

## 13. Remediation

Invalidate a credential at the server when it is revoked: keep a revocation list keyed by the token id, or issue
short-lived tokens with refresh rotation, so a deleted or logged-out token stops working at once
(ASVS v5.0.0-7.4.1, RFC 7009).
