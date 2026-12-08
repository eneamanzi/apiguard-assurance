# 1.6 Session Cookie Safety

> **Audience:** analysts, contributors · **Source of truth:**
> [`src/tests/domain_1/test_1_6_session_cookie_safety.py`](../../../src/tests/domain_1/test_1_6_session_cookie_safety.py)

<!-- [[[cog import generate_docs as g; cog.out(g.test_header("1.6", page=cog.inFile)) ]]] -->

|  |  |
|---|---|
| Test ID | `1.6` |
| Name | Session Cookie Safety |
| Domain | 1 - Identity and Authentication |
| Priority / strategy | P3 / GREY_BOX |
| Effect | READ_ONLY |
| CWE | CWE-1004 |
| Standards | `OWASP API2:2023`, `OWASP ASVS v5.0.0-3.3.1`, `OWASP ASVS v5.0.0-3.3.2`, `OWASP ASVS v5.0.0-3.3.4`, `CWE-614`, `CWE-1275`, `RFC 6265, Section 4.1.2` |
| Tags | `authentication`, `session` |
| Prerequisites | none |
| Needs | `USER_ACCOUNT` |
| Parameters | none |

<!-- [[[end]]] -->

**Same group:** tests `1.1` and `1.7`.

## 1. Guarantee

A session the target keeps in a cookie is kept safely: every cookie a login sets carries `Secure`, `HttpOnly` and a
restricting `SameSite`, and a `__Host-` or `__Secure-` name prefix. The cookie that carries the session is judged at
CERTAIN when the configuration names it; every other cookie the login sets is judged the same way at FIRM, since
whether it carries the session is not proven (and `HttpOnly` is not asked of an anti-CSRF cookie).

A PASS promises that the cookies this login set carry the four protections. It promises nothing about a session the
target keeps elsewhere (a token in the body is `1.1`'s and `1.2`'s business), nothing about revocation (`1.4`) and
nothing about session fixation, which this test does not check (see the limitations).

**How it is violated.**

- **Session cookie sent over plain HTTP.** The cookie lacks `Secure`, so the browser also sends it on a plain-HTTP
  request, where anyone on the path reads the session (CWE-614).
- **Session cookie readable by scripts.** The cookie lacks `HttpOnly`, so one cross-site scripting flaw hands the
  session over (CWE-1004).
- **Session cookie sent cross-site.** The cookie has no `SameSite`, or `SameSite=None`, so another site makes the
  browser send it with a request the user did not mean (cross-site request forgery, CWE-1275).
- **Session cookie overwritable.** The cookie name has no `__Host-` or `__Secure-` prefix, so a plain-HTTP page or
  a subdomain can set a cookie of the same name and replace the session. `__Secure-` guarantees only that the
  cookie was set over HTTPS; only `__Host-` also stops a subdomain from setting a cookie of the same name
  (ASVS v5.0.0-3.3.3), and this test accepts either (ASVS v5.0.0-3.3.1).

## 2. Test

### 2.1 Sub-tests

| Sub-test | What it verifies |
|---|---|
| `cookie_attributes` | **Session cookie sent over plain HTTP**, **Session cookie readable by scripts** (not asked of a name containing `csrf` or `xsrf`), **Session cookie sent cross-site** (`Strict` and `Lax` both restrict) and **Session cookie overwritable**: the attributes and the name of every cookie of user_a's login response except one being cleared; CERTAIN on the cookie the credential is read from (`cookie:<name>`), FIRM on the others |

### 2.2 Preconditions and reference responses

None: the evidence is the `Set-Cookie` headers of a response that has already been received.

### 2.3 Probes

None. Every cookie of the login response is read, except one the response is clearing (an empty value, `Max-Age`
zero or negative, a past `Expires`): a login often clears a stale cookie, and the attributes of a cookie being
removed say nothing.

**Every cookie is judged, whatever its name.** A fixed list of names (`session`, `sid`, `PHPSESSID`, `JSESSIONID`,
`connect.sid`, ...) would skip exactly the cookie whose name nobody guessed.

## 3. Oracle

<!-- [[[cog import generate_docs as g; cog.out(g.oracle_table("1.6")) ]]] -->

| Case | Outcome / detail | Confidence |
|---|---|---|
| a cookie the login sets has `Secure`, `HttpOnly` (not asked of an anti-CSRF cookie), `SameSite=Strict` or `Lax`, and a `__Host-` or `__Secure-` name | `ENFORCED/COOKIE_SAFE` | - |
| the cookie the configuration reads the credential from (`cookie:<name>`) lacks `Secure` | `VIOLATION/COOKIE_WITHOUT_SECURE` | CERTAIN |
| the cookie the configuration reads the credential from (`cookie:<name>`) lacks `HttpOnly` (its name has neither `csrf` nor `xsrf`) | `VIOLATION/COOKIE_WITHOUT_HTTPONLY` | CERTAIN |
| the cookie the configuration reads the credential from (`cookie:<name>`) lacks a restricting `SameSite` (absent, `None` or another value) | `VIOLATION/COOKIE_WITHOUT_SAMESITE` | CERTAIN |
| the cookie the configuration reads the credential from (`cookie:<name>`) lacks a `__Host-` or `__Secure-` name prefix | `VIOLATION/COOKIE_WITHOUT_PREFIX` | CERTAIN |
| another cookie the login sets (whether it carries the session is not proven: it may be a load balancer's) lacks `Secure` | `VIOLATION/COOKIE_WITHOUT_SECURE` | FIRM |
| another cookie the login sets (whether it carries the session is not proven: it may be a load balancer's) lacks `HttpOnly` (its name has neither `csrf` nor `xsrf`) | `VIOLATION/COOKIE_WITHOUT_HTTPONLY` | FIRM |
| another cookie the login sets (whether it carries the session is not proven: it may be a load balancer's) lacks a restricting `SameSite` (absent, `None` or another value) | `VIOLATION/COOKIE_WITHOUT_SAMESITE` | FIRM |
| another cookie the login sets (whether it carries the session is not proven: it may be a load balancer's) lacks a `__Host-` or `__Secure-` name prefix | `VIOLATION/COOKIE_WITHOUT_PREFIX` | FIRM |

<!-- [[[end]]] -->

## 4. Validation

### 4.1 Oracle cases

<!-- [[[cog import generate_docs as g; cog.out(g.oracle_validation("1.6", page=cog.inFile)) ]]] -->

Every case of the oracle, produced on a lab and judged by the code: E1, [oracle validation](../../../experiments/README.md), campaign at commit `200ba46`. 9 of 9 produced cases gave the declared outcome; 0 no lab can produce.

| Case | Lab, how it is produced | Result |
|---|---|---|
| `cookie_attributes/ENFORCED/COOKIE_SAFE` | forgejo-kong: a temporary route /lab-login answers 204 with '__Host-sid=...; Path=/; Secure; HttpOnly; SameSite=Strict' and 'AWSALB=...; Path=/'; the run logs in through it (credential read from cookie:__Host-sid, sent back as cookie __Host-sid) with a copy of the specification without security schemes: __Host-sid has every attribute | OK |
| `cookie_attributes/VIOLATION/COOKIE_WITHOUT_SECURE/CERTAIN` | forgejo-kong: the temporary route /lab-login answers 204 with 'sid=...; Path=/' only, and the run reads the credential from cookie:sid (sent back as cookie sid), specification without security schemes: the session cookie lacks Secure | OK |
| `cookie_attributes/VIOLATION/COOKIE_WITHOUT_HTTPONLY/CERTAIN` | forgejo-kong: the same run as COOKIE_WITHOUT_SECURE/CERTAIN: the session cookie sid lacks HttpOnly | OK |
| `cookie_attributes/VIOLATION/COOKIE_WITHOUT_SAMESITE/CERTAIN` | forgejo-kong: the same run as COOKIE_WITHOUT_SECURE/CERTAIN: the session cookie sid has no SameSite | OK |
| `cookie_attributes/VIOLATION/COOKIE_WITHOUT_PREFIX/CERTAIN` | forgejo-kong: the same run as COOKIE_WITHOUT_SECURE/CERTAIN: the session cookie is named sid, without __Host- or __Secure- | OK |
| `cookie_attributes/VIOLATION/COOKIE_WITHOUT_SECURE/FIRM` | forgejo-kong: the same run as COOKIE_SAFE: the second cookie AWSALB, not the one the credential is read from, lacks Secure | OK |
| `cookie_attributes/VIOLATION/COOKIE_WITHOUT_HTTPONLY/FIRM` | forgejo-kong: the same run as COOKIE_SAFE: AWSALB lacks HttpOnly | OK |
| `cookie_attributes/VIOLATION/COOKIE_WITHOUT_SAMESITE/FIRM` | forgejo-kong: the same run as COOKIE_SAFE: AWSALB has no SameSite | OK |
| `cookie_attributes/VIOLATION/COOKIE_WITHOUT_PREFIX/FIRM` | forgejo-kong: the same run as COOKIE_SAFE: AWSALB has neither __Host- nor __Secure- in its name | OK |

<!-- [[[end]]] -->

### 4.2 Results on the labs

<!-- [[[cog import generate_docs as g; cog.out(g.lab_results("1.6", page=cog.inFile)) ]]] -->

Each lab as built, reset, every test run (the first of the runs): E2, [complete run](../../../experiments/README.md), campaign at commit `200ba46`. After each finding, where its fix goes: the service, the gateway, the service or the gateway, or the specification; set aside when it depends on where the tool runs from (not counted).

| Lab | Status | Findings (where each comes from), or why |
|---|---|---|
| forgejo-kong | SKIP | The login response of role user_a (resource 'forgejo-token') set no cookie (a cookie being cleared does not count): this target keeps no session in a cookie, so there is nothing to judge. |
| crapi-kong | SKIP | The login response of role user_a (resource 'crapi-login') set no cookie (a cookie being cleared does not count): this target keeps no session in a cookie, so there is nothing to judge. |
| forgejo-apisix | SKIP | The login response of role user_a (resource 'forgejo-token') set no cookie (a cookie being cleared does not count): this target keeps no session in a cookie, so there is nothing to judge. |

<!-- [[[end]]] -->

## 5. Limitations

- Only the login of role `user_a` is read.
- A target that keeps no session in a cookie is skipped, which says nothing about how it keeps its session.
- Which cookie carries the session is proven only when the configuration reads the credential from it
  (`values.credential: cookie:<name>`); otherwise the value is redacted in the record, a cookie cannot be replayed
  alone to find out, and its findings are FIRM.

Other ways the guarantee can be violated, not verified here:

- **Session fixation.** The session identifier is not renewed when the user logs in, so a cookie an attacker
  obtained before the login becomes the victim's session: not checked, because it needs a login that can be repeated
  while carrying a cookie obtained before it. The prepared-resource mechanism logs in once per role, and a form login
  with a CSRF token is not something the tool can drive in a general way; comparing two unrelated visits would prove
  nothing.
- **Session outlives its token.** The session key's TTL in the store is longer than the token's lifetime, so the
  session is reused after the token has expired: the tool does not have the session store's configuration.
- **Revocation lost in replication.** The store replicates asynchronously, so a session revoked on one node stays
  valid on another: the store's replication mode is not read either.
- **Session value also in the body.** The login returns the cookie's value in the response body too, so scripts
  read it despite `HttpOnly` (ASVS v5.0.0-3.3.4): not checked, since the value is redacted in the record.
- **Subdomain overwriting a `__Secure-` cookie.** A subdomain served over HTTPS sets `__Secure-<name>` with a
  `Domain` of the parent and replaces the session: a `__Secure-` prefix is accepted, `__Host-` (ASVS v5.0.0-3.3.3,
  Level 2) is not required.
- **Predictable session identifier.** The identifier has too little randomness, or does not come from a CSPRNG, so
  it can be guessed: a property of the generating library, not observable from one cookie value.

## 6. Sources

- OWASP API2:2023 Broken Authentication: https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/
- OWASP ASVS v5.0.0-3.3.1 (`Secure`), v5.0.0-3.3.4 (`HttpOnly` on a cookie scripts must not read) and
  v5.0.0-3.3.2 (`SameSite` "set according to the purpose of the cookie"):
  https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md
- CWE-1004 Sensitive Cookie Without 'HttpOnly' Flag: https://cwe.mitre.org/data/definitions/1004.html
- CWE-614 Sensitive Cookie in HTTPS Session Without 'Secure' Attribute: https://cwe.mitre.org/data/definitions/614.html
- CWE-1275 Sensitive Cookie with Improper SameSite Attribute: https://cwe.mitre.org/data/definitions/1275.html
- CWE-384 Session Fixation (the check left out): https://cwe.mitre.org/data/definitions/384.html
- RFC 6265 section 4.1.2 (the attributes of a cookie): https://www.rfc-editor.org/rfc/rfc6265.html#section-4.1.2

## 7. Inputs

The login artefact of role `user_a` (`TestContext.login_artefact`): the record of the login request and its
response, kept by the engine for the tests that read it. The engine obtains the credential of every account a test
declares as a need before running it, so the artefact is there whenever the role is configured as a login.

**This test sends no request of its own.**

## 8. Outcomes

SKIP, with the reason, when the credential does not come from a login (`credentials.auth_type` is not `login`, so
there is no login response to read), or when the login response set no cookie: a target that keeps no session in a
cookie has nothing to judge here. Both lab applications answer a login with a token in the body.

## 9. Findings

<!-- [[[cog import generate_docs as g; cog.out(g.finding_titles("1.6")) ]]] -->

- "Login cookie without <attribute>: <name>"

<!-- [[[end]]] -->

`evidence_ref` the login response; each finding cites its own CWE and ASVS requirement.

## 10. Effects on the target

`READ_ONLY`, and no request at all: the login has already happened.

## 11. Per gateway

Independent of the gateway, and a gateway that manages the session itself is covered by the same reading: the
cookies it adds to the login response are judged like any other.

## 12. Configuration

None. 
## 13. Remediation

Set `Secure`, `HttpOnly` and `SameSite=Strict` (or `Lax` where a cross-site navigation must keep the session) on
every cookie that carries a session, name it with the `__Host-` prefix (or `__Secure-`), and renew the identifier
when the user authenticates.
