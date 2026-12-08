# 6.2 Security Headers Audit

> **Audience:** analysts, contributors · **Source of truth:**
> [`src/tests/domain_6/test_6_2_security_headers_audit.py`](../../../src/tests/domain_6/test_6_2_security_headers_audit.py), [`src/tests/helpers/sampling.py`](../../../src/tests/helpers/sampling.py)

<!-- [[[cog import generate_docs as g; cog.out(g.test_header("6.2", page=cog.inFile)) ]]] -->

|  |  |
|---|---|
| Test ID | `6.2` |
| Name | Security Headers Audit |
| Domain | 6 - Configuration and Hardening |
| Priority / strategy | P3 / BLACK_BOX |
| Effect | READ_ONLY |
| CWE | CWE-1021 |
| Standards | `OWASP API8:2023`, `OWASP ASVS v5.0.0-3.4.2`, `OWASP ASVS v5.0.0-3.4.4`, `OWASP ASVS v5.0.0-3.4.6` |
| Tags | `security-headers`, `cors` |
| Prerequisites | none |
| Needs | - |
| Parameters | none |

<!-- [[[end]]] -->

**Same group:** tests `6.1`, `6.4`. HSTS is test `1.5`.

## 1. Guarantee

The defensive security headers are present, sound, and consistent across the services of the API. A PASS promises
`X-Content-Type-Options: nosniff`, a framing protection (a CSP `frame-ancestors` that does not allow any site, or
X-Frame-Options when there is none), and a CORS policy that allows, with credentials, neither an arbitrary origin (on a
read or on the preflight of a write), nor the `null` origin (on a read), nor `*`, on every sampled endpoint. OWASP API8:2023; ASVS v5.0.0-3.4.2 (CORS), 3.4.4 (nosniff), 3.4.6 (frame-ancestors).
Primary CWE: CWE-1021 (improper restriction of rendered UI layers or frames), the weakness the framing sub-test
looks for, allowed for mapping in CWE 4.20; CWE-16 is not used because it is a category prohibited for mapping.
The headers protect a browser that reads the API's answers; ASVS V3 states that its requirements do not apply to
machine-to-machine solutions, where a missing header is a hardening gap rather than an exposure.

**How it is violated.**

- **MIME sniffing.** Without `X-Content-Type-Options: nosniff` a browser may run a response it sniffs as script or
  HTML (an uploaded file, a JSON error echoing input), turning stored data into XSS.
- **Clickjacking.** No `frame-ancestors` and no `X-Frame-Options`, or a `frame-ancestors` allowing any site: a
  hostile page frames the answer (for an answer rendered as a page, it tricks the user into clicking a
  state-changing action; for an API answer, into dragging its content out). The OWASP REST Security Cheat Sheet asks
  every API answer for `frame-ancestors 'none'`.
- **Selective misconfiguration across services.** A header is set on the routes of some services and not on
  others: the gateway's per-route configuration leaves a hole that the routes checked by hand do not show.
- **Arbitrary origin trusted with credentials.** The server reflects any `Origin` in
  `Access-Control-Allow-Origin` together with `Access-Control-Allow-Credentials: true`: any website the user visits
  reads the user's authenticated responses; granted on the preflight (`OPTIONS` with
  `Access-Control-Request-Method`), it also lets that site send credentialed writes.
- **Null origin trusted with credentials.** `Access-Control-Allow-Origin: null` with credentials: any site sends
  `Origin: null` from a sandboxed iframe, and reads the user's authenticated responses as above.
- **CORS wildcard with credentials.** `Access-Control-Allow-Origin: *` together with
  `Access-Control-Allow-Credentials: true`: browsers refuse the combination, but it shows a policy meant to share
  credentialed responses with any origin, one change (reflecting the origin) away from the previous way.

## 2. Test

### 2.1 Sub-tests

| Sub-test | What it verifies |
|---|---|
| `content_type_options` | **MIME sniffing** and **Selective misconfiguration across services**: `X-Content-Type-Options: nosniff` (its first value) on every usable sampled answer, absent everywhere (`MISSING`) or on some only (`INCONSISTENT`) |
| `framing_protection` | **Clickjacking** and **Selective misconfiguration across services**: a CSP `frame-ancestors` not allowing any site, or else `X-Frame-Options` `DENY`/`SAMEORIGIN`, on every usable sampled answer |
| `cors_not_wildcard` | **Arbitrary origin trusted with credentials**, **Null origin trusted with credentials** and **CORS wildcard with credentials**: on each sampled path, the answers to a `GET` with an arbitrary `Origin`, a `GET` with `Origin: null` and a preflight with the arbitrary `Origin`, the most severe of the three counting (the CORS part of guarantee 6.3, which has no test of its own) |

### 2.2 Preconditions and reference responses

The attack surface. For CORS, an arbitrary `Origin` and `null` are sent and their reflection judged; no other
reference.

### 2.3 Probes

For each sampled operation (a `GET` or a `HEAD`, each read with a `GET`), one unauthenticated GET (the two header
checks) and, when that answer is usable, three CORS probes: a GET with an arbitrary `Origin`, a GET with
`Origin: null`, and an `OPTIONS` preflight with the arbitrary `Origin` and `Access-Control-Request-Method: POST`.
READ_ONLY.

## 3. Oracle

Each check is judged over the sample: an answer of the table below is not the API's (it may be the gateway's own
error page) and is left out; with no usable answer left a sub-test is `NOT_VERIFIABLE` with their reason.

<!-- [[[cog import generate_docs as g; cog.out(g.oracle_table("6.2")) ]]] -->

**`content_type_options`**

| Case | Outcome / detail | Confidence |
|---|---|---|
| `X-Content-Type-Options: nosniff` (its first value) on every usable sampled answer | `ENFORCED/PRESENT` | - |
| `X-Content-Type-Options: nosniff` (its first value) absent from every usable sampled answer | `VIOLATION/MISSING` | CERTAIN |
| `X-Content-Type-Options: nosniff` (its first value) on some sampled answers and absent from others | `VIOLATION/INCONSISTENT` | CERTAIN |

**`framing_protection`**

| Case | Outcome / detail | Confidence |
|---|---|---|
| a CSP `frame-ancestors` not allowing any site, or else `X-Frame-Options` with one value, `DENY` or `SAMEORIGIN`, on every usable sampled answer | `ENFORCED/PRESENT` | - |
| a CSP `frame-ancestors` not allowing any site, or else `X-Frame-Options` with one value, `DENY` or `SAMEORIGIN`, absent from every usable sampled answer | `VIOLATION/MISSING` | CERTAIN |
| a CSP `frame-ancestors` not allowing any site, or else `X-Frame-Options` with one value, `DENY` or `SAMEORIGIN`, on some sampled answers and absent from others | `VIOLATION/INCONSISTENT` | CERTAIN |
| framing is refused on every sampled answer, by `X-Frame-Options` alone on some (ASVS v5.0.0-3.4.6 asks for `frame-ancestors`: a note) | `ENFORCED/XFO_ONLY` | - |

**`cors_not_wildcard`**

| Case | Outcome / detail | Confidence |
|---|---|---|
| an answer to the arbitrary `Origin` (a GET, or a preflight that succeeded) reflects it with `Access-Control-Allow-Credentials: true` | `VIOLATION/CORS_ORIGIN_REFLECTED` | CERTAIN |
| a preflight with an error status reflects the arbitrary `Origin` with `Access-Control-Allow-Credentials: true` (a browser fails it: it assumes the routes where the preflight succeeds share the policy) | `VIOLATION/CORS_ORIGIN_REFLECTED` | FIRM |
| the answer to `Origin: null` allows `null` with `Access-Control-Allow-Credentials: true` | `VIOLATION/CORS_NULL_ORIGIN` | CERTAIN |
| an answer carries `Access-Control-Allow-Origin: *` with credentials (browsers refuse it) | `VIOLATION/CORS_WILDCARD_CREDENTIALS` | FIRM |
| some answers grant CORS, none to the arbitrary origin with credentials | `ENFORCED/CORS_BOUNDED` | - |
| no served answer to the cross-origin probes grants their origin | `ENFORCED/ORIGIN_NOT_ALLOWED` | - |
| no answer to the cross-origin probes was served, and the refusals (`401`, `403`, ...) grant nothing: the policy of a served answer is not seen | `NOT_VERIFIABLE/PROBE_NOT_SERVED` | - |

<!-- [[[end]]] -->

A header sent twice reaches the test joined (`nosniff, nosniff`, httpx's reading of repeated fields): nosniff counts
when its first value is `nosniff` (the Fetch standard), X-Frame-Options when all its values are the same `DENY` or
`SAMEORIGIN` (the HTML standard). `CORS_WILDCARD_CREDENTIALS` is FIRM: browsers refuse `*` with credentials (Fetch standard), so it exposes nothing as
it stands; it shows a policy meant to share credentialed responses with any origin (ASVS v5.0.0-3.4.2 allows `*`
only without sensitive information).

<!-- [[[cog import generate_docs as g; cog.out(g.uninformative_answers("6.2", page=cog.inFile)) ]]] -->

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

<!-- [[[cog import generate_docs as g; cog.out(g.oracle_validation("6.2", page=cog.inFile)) ]]] -->

Every case of the oracle, produced on a lab and judged by the code: E1, [oracle validation](../../../experiments/README.md), campaign at commit `200ba46`. 18 of 18 produced cases gave the declared outcome; 0 no lab can produce.

| Case | Lab, how it is produced | Result |
|---|---|---|
| `content_type_options/ENFORCED/PRESENT` | forgejo-kong: the lab as built: the service's response-transformer sets X-Content-Type-Options: nosniff on the sampled answer | OK |
| `content_type_options/VIOLATION/MISSING/CERTAIN` | forgejo-kong: forgejo-service's response-transformer no longer adds or replaces X-Content-Type-Options and X-Frame-Options and removes Forgejo's own | OK |
| `content_type_options/VIOLATION/INCONSISTENT/CERTAIN` | crapi-kong: crAPI's response-transformer sets nosniff and X-Frame-Options under replace only, so the community service's answers (which send neither) lack them while identity's and workshop's carry them | OK |
| `framing_protection/ENFORCED/PRESENT` | forgejo-kong: forgejo-service's response-transformer adds Content-Security-Policy: default-src 'self'; frame-ancestors 'none', so every sampled answer has a frame-ancestors that allows no site | OK |
| `framing_protection/VIOLATION/MISSING/CERTAIN` | forgejo-kong: forgejo-service's response-transformer no longer sets X-Frame-Options and removes Forgejo's own SAMEORIGIN; its CSP (default-src 'self') has no frame-ancestors | OK |
| `framing_protection/VIOLATION/INCONSISTENT/CERTAIN` | crapi-kong: crAPI's response-transformer sets X-Frame-Options under replace only, so the community service's answers lack it while identity's and workshop's carry it | OK |
| `framing_protection/ENFORCED/XFO_ONLY` | forgejo-kong: the lab as built: X-Frame-Options: DENY on the sampled answer and a CSP default-src 'self' without frame-ancestors | OK |
| `cors_not_wildcard/VIOLATION/CORS_ORIGIN_REFLECTED/CERTAIN` | forgejo-kong: a temporary route GET ~/api/v1/orgs$ whose pre-function (header_filter) sends back the request's Origin with Access-Control-Allow-Credentials true on Forgejo's answer | OK |
| `cors_not_wildcard/VIOLATION/CORS_ORIGIN_REFLECTED/FIRM` | forgejo-kong: a route OPTIONS ~/api/v1/orgs$ whose pre-function answers 404 reflecting the Origin with Access-Control-Allow-Credentials true: the preflight fails yet reflects | OK |
| `cors_not_wildcard/VIOLATION/CORS_NULL_ORIGIN/CERTAIN` | forgejo-kong: a temporary route GET ~/api/v1/orgs$ whose pre-function (header_filter) sends Access-Control-Allow-Origin: null with Access-Control-Allow-Credentials true to Origin: null only, on Forgejo's answer | OK |
| `cors_not_wildcard/VIOLATION/CORS_WILDCARD_CREDENTIALS/FIRM` | forgejo-kong: a temporary route GET ~/api/v1/orgs$ whose pre-function (header_filter) sends Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials true on Forgejo's answer | OK |
| `cors_not_wildcard/ENFORCED/CORS_BOUNDED` | crapi-kong: the lab as built: crAPI's answers grant CORS, none to the arbitrary origin with credentials | OK |
| `cors_not_wildcard/ENFORCED/ORIGIN_NOT_ALLOWED` | forgejo-kong: the lab as built: Forgejo serves GET /api/v1/orgs to the arbitrary Origin with no CORS header | OK |
| `cors_not_wildcard/NOT_VERIFIABLE/PROBE_NOT_SERVED` | forgejo-kong: a temporary route GET and OPTIONS ~/api/v1/orgs$ (the only sampled read) answers 401 itself with request-termination, with no CORS header, to the plain GET and to the three cross-origin probes | OK |
| `*/NOT_VERIFIABLE/UPSTREAM_UNAVAILABLE` | forgejo-kong: a temporary route on the sampled read GET ~/api/v1/orgs$ answers 503 itself, to the plain GET and to the cross-origin probe | OK |
| `*/NOT_VERIFIABLE/RATE_LIMITED` | forgejo-kong: a temporary route on the sampled read GET ~/api/v1/orgs$ answers 429 itself | OK |
| `*/NOT_VERIFIABLE/SERVER_ERROR` | forgejo-kong: a temporary route GET ~/api/v1/orgs$ answers 500 itself | OK |
| `*/NOT_VERIFIABLE/NO_RESPONSE` | forgejo-kong: a temporary route on the sampled read GET ~/api/v1/orgs$ sleeps 7 s before proxying, past the run's read timeout of 5 s | OK |

<!-- [[[end]]] -->

### 4.2 Results on the labs

<!-- [[[cog import generate_docs as g; cog.out(g.lab_results("6.2", page=cog.inFile)) ]]] -->

Each lab as built, reset, every test run (the first of the runs): E2, [complete run](../../../experiments/README.md), campaign at commit `200ba46`. After each finding, where its fix goes: the service, the gateway, the service or the gateway, or the specification; set aside when it depends on where the tool runs from (not counted).

| Lab | Status | Findings (where each comes from), or why |
|---|---|---|
| forgejo-kong | PASS | 3 enforced. 1 endpoint(s) sampled. |
| crapi-kong | PASS | 3 enforced. 3 endpoint(s) sampled. |
| forgejo-apisix | PASS | 3 enforced. 1 endpoint(s) sampled. |

<!-- [[[end]]] -->

## 5. Limitations

- The sample is one operation per service prefix, or the 8 shortest operations when no prefix is derived.
- X-Frame-Options alone is accepted for framing (`XFO_ONLY`, with a note), although ASVS 5.0 marks it obsolete in
  favour of CSP `frame-ancestors`: it still protects browsers. When a CSP `frame-ancestors` is present it decides, as
  in a browser: one allowing any site (`*`, `http:`, `https:`, `http://*`, `https://*`) fails even next to
  `X-Frame-Options: DENY`. A response with several policies (a repeated header) is read as a browser reads it: every
  policy is enforced, so framing is refused when any one refuses it.
- A preflight that reflects the arbitrary origin with credentials but answers an error status is `CORS_ORIGIN_REFLECTED`
  at FIRM, not CERTAIN: a browser fails such a preflight (Fetch standard, section 4.8), so the finding assumes the
  routes where it succeeds share the policy.
- A CORS grant to the arbitrary origin without `Access-Control-Allow-Credentials: true` is `CORS_BOUNDED`: a browser
  then sends no cookie, so the responses it reads are the ones the probing site could fetch itself. ASVS
  v5.0.0-3.4.2 asks for an allowlist even then; that part is not judged.

Other ways the guarantee can be violated, not verified here:

- **Missing HSTS.** A man in the middle strips HTTPS from a user's first HTTP request: test `1.5` (`hsts_present`)
  checks it.
- **Missing or permissive Content-Security-Policy.** No policy, or one with `default-src *` and no `object-src` or
  `base-uri` restriction: the policy's content (ASVS v5.0.0-3.4.3) is not judged, only its `frame-ancestors`. An API
  answers data, not pages that load scripts: the OWASP REST Security Cheat Sheet asks every API response a browser may
  consume for `frame-ancestors 'none'` and lists the rest of the policy among the headers that add security only to
  responses rendered as HTML.
- **No Permissions-Policy.** Browser features the application does not use stay available to injected content: not
  judged, because it is not an ASVS v5.0.0 V3.4 requirement.
- **Selective misconfiguration within a service.** A header is set on one route of a service and not on another,
  or only on unauthenticated answers: one unauthenticated read per service is compared, not every route.
- **Origin validated by a pattern.** An allow-list matched as a prefix or a suffix (`trusted.com.evil.net`,
  `eviltrusted.com`) trusts a site the attacker registers: the probes use one unrelated origin and `null`, not
  look-alikes of an origin the API trusts, which the test does not know.

## 6. Sources

- OWASP API8:2023 Security Misconfiguration: https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/
- OWASP ASVS v5.0.0-3.4.2, 3.4.4, 3.4.6 (Web Frontend Security headers): https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md
- OWASP REST Security Cheat Sheet, Security Headers (the headers for API responses; CSP beyond `frame-ancestors` only for HTML): https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html#security-headers
- CWE-1021 Improper Restriction of Rendered UI Layers (clickjacking): https://cwe.mitre.org/data/definitions/1021.html

## 7. Inputs

A sample of documented `GET` and `HEAD` operations (each read with a `GET`), one per service prefix, or the 8
shortest operations when no prefix is derived (`src/tests/helpers/sampling.py`). No credential (the
headers must be on every response, including public ones).

## 8. Outcomes

SKIP without a documented GET or HEAD. FAIL on a missing, inconsistent or unsafe-CORS header; PASS when all three hold
across the sample, partial when a sub-test could not be judged (the cross-origin probes refused, or the answers
unusable); INCONCLUSIVE when no sub-test could be judged.

## 9. Findings

<!-- [[[cog import generate_docs as g; cog.out(g.finding_titles("6.2")) ]]] -->

- "X-Content-Type-Options: nosniff inconsistent across services"
- "X-Content-Type-Options: nosniff missing"
- "Clickjacking protection inconsistent across services"
- "Clickjacking protection missing"
- "Unsafe CORS: an arbitrary origin is allowed with credentials"
- "Unsafe CORS: an arbitrary origin is reflected with credentials on a refused preflight"
- "Unsafe CORS: the null origin is allowed with credentials"
- "CORS allows any origin ('*') together with credentials"

<!-- [[[end]]] -->

Each names how many sampled endpoints and an example. The proof (`evidence_ref`) is the response of that example
endpoint, and for CORS the answer to the cross-origin probe on it that showed the grant.

## 10. Effects on the target

`READ_ONLY`.

## 11. Per gateway

Independent of the adapter: the headers are the gateway's or the app's; the probe reads them. Consistency across
services is exactly what a per-route gateway misconfiguration breaks.

## 12. Configuration

None.

## 13. Remediation

Set the headers at the gateway for every route: `X-Content-Type-Options: nosniff`, `Content-Security-Policy:
frame-ancestors 'self'` (and `object-src 'none'`, `base-uri 'none'`), and a CORS allow-list of trusted origins
(never `*` with credentials).
