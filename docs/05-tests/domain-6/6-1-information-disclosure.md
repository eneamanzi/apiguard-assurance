# 6.1 Error and Information Disclosure

> **Audience:** analysts, contributors · **Source of truth:**
> [`src/tests/domain_6/test_6_1_information_disclosure.py`](../../../src/tests/domain_6/test_6_1_information_disclosure.py), [`src/tests/helpers/response_inspector.py`](../../../src/tests/helpers/response_inspector.py)

<!-- [[[cog import generate_docs as g; cog.out(g.test_header("6.1", page=cog.inFile)) ]]] -->

|  |  |
|---|---|
| Test ID | `6.1` |
| Name | Error and Information Disclosure |
| Domain | 6 - Configuration and Hardening |
| Priority / strategy | P2 / GREY_BOX |
| Effect | CHANGES_DATA |
| CWE | CWE-209 |
| Standards | `OWASP API8:2023`, `OWASP ASVS v5.0.0-13.4.2`, `OWASP ASVS v5.0.0-13.4.6`, `OWASP ASVS v5.0.0-16.5.1` |
| Tags | `information-disclosure`, `error-handling` |
| Prerequisites | none |
| Needs | `USER_ACCOUNT` |
| Parameters | none |

<!-- [[[end]]] -->

**Same group:** tests `6.2`, `6.4` (what a response lets out). Guarantee `6.3` (layer-7 hardening) has no test of its own; its CORS and timeout parts are covered by `6.2` and `4.2`.

## 1. Guarantee

A response, in an error or a normal condition, discloses no internal information. A PASS promises that a provoked
error carried no stack trace or database error, a sampled read no debug field, and neither a sampled read nor a
provoked error a leaky version header. It says
nothing about the endpoints outside the sample, nor about errors provoked by other inputs. The standards: OWASP
API8:2023, CWE-209; ASVS v5.0.0-16.5.1 (a generic message to the client), v5.0.0-13.4.2 (debug modes disabled),
v5.0.0-13.4.6 (no version disclosure; Level 3).

**How it is violated.**

- **Stack trace in the response.** An invalid input gives an error whose body carries an exception trace, a
  database error message, a file-system path or a framework version (the error page of a debug mode left on is one):
  the attacker learns the framework, the database, their versions and their applicable CVEs.
- **Residual debug field.** A normal response still carries a debug or internal field (`_debug`, `_sql`,
  `stackTrace`, `shardKey`) that exposes queries, storage layout or internal identifiers.
- **Version header.** Responses carry `X-Powered-By: Express`, `Server: nginx/1.18.0` or a `Via` naming a product
  and its version, on a normal answer or only on an error page: the attacker learns the stack.

## 2. Test

### 2.1 Sub-tests

| Sub-test | What it verifies |
|---|---|
| `no_stack_trace` | **Stack trace in the response**: the body of the error provoked by a malformed JSON body, scanned for trace markers, database error messages (literal ones from sqlmap's DBMS error list), file-system paths and framework versions |
| `no_debug_field` | **Residual debug field**: the field names, at any depth, of the served JSON bodies of the sampled reads |
| `no_leaky_header` | **Version header**: `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, and `Server` or `Via` naming a version, on every usable answer of the sampled reads and of the error probes |

### 2.2 Preconditions and reference responses

user_a is required (GREY_BOX). No reference responses: the detection is on the response content itself.

### 2.3 Probes

For each sampled operation, a normal `GET` or `HEAD` (debug fields in the body, leaky headers). Malformed-JSON
requests to the documented writes in turn, declared `Content-Type: application/json` so that the server's JSON parser runs, until one
is parsed into an error (a `400`, `422` or server error), at most five. The request's own URL
and path are taken out of the error body before it is scanned (an echoed `/app/...` path is not the server's).
The headers of each error probe's answer are read for a leaky header too, as a read's are.
CHANGES_DATA, for the reason in section 10.

## 3. Oracle

<!-- [[[cog import generate_docs as g; cog.out(g.oracle_table("6.1")) ]]] -->

**`no_stack_trace`**

| Case | Outcome / detail | Confidence |
|---|---|---|
| the answer to a malformed JSON body carries a stack trace, a database error, a file-system path or a framework version (the request's own path left out) | `VIOLATION/STACK_TRACE` | FIRM |
| the malformed body is rejected by the parser (`400`, `422`) or causes a server error, with no such marker | `ENFORCED/NO_STACK_TRACE` | - |
| none of up to 5 writes parsed the body (refused before parsing, `404`, `415`, accepted): no error was provoked | `NOT_VERIFIABLE/ERROR_NOT_PROVOKED` | - |
| the specification documents no write (`POST`, `PUT`, `PATCH`) | `NOT_APPLICABLE/NO_ERROR_PROBE` | - |

**`no_debug_field`**

| Case | Outcome / detail | Confidence |
|---|---|---|
| a served JSON body has a debug-named field at any depth (`_debug`, `_sql...`, `debugInfo`, `stackTrace`, `shardKey`, ...) | `VIOLATION/DEBUG_FIELD` | FIRM |
| the served JSON bodies looked at carry no debug-named field | `ENFORCED/CLEAN` | - |
| no sampled read was served a JSON object (or an array of objects): no field was looked at | `NOT_VERIFIABLE/NO_JSON_OBJECT` | - |
| the specification documents no `GET` or `HEAD` | `NOT_APPLICABLE/NO_READ_ENDPOINT` | - |

**`no_leaky_header`**

| Case | Outcome / detail | Confidence |
|---|---|---|
| a sampled read, or an error probe's answer, carries a leaky header naming a version | `VIOLATION/LEAKY_HEADER` | CERTAIN |
| a sampled read, or an error probe's answer, carries `X-Powered-By` or `X-AspNet*` without a version | `VIOLATION/LEAKY_HEADER` | FIRM |
| no sampled read and no error probe's answer carries a leaky header | `ENFORCED/CLEAN` | - |
| the specification documents no `GET` or `HEAD` | `NOT_APPLICABLE/NO_READ_ENDPOINT` | - |

<!-- [[[end]]] -->

<!-- [[[cog import generate_docs as g; cog.out(g.uninformative_answers("6.1", page=cog.inFile)) ]]] -->

The answers that say nothing about the guarantee by themselves, one rule for every test ([assessment model](../../04-architecture/03-assessment-model.md#answers-that-say-nothing-about-the-guarantee)), generated from the code:

| Answer | Sub-tests | Outcome / detail |
|---|---|---|
| `UPSTREAM_UNAVAILABLE` | `no_debug_field`, `no_leaky_header` | `NOT_VERIFIABLE/UPSTREAM_UNAVAILABLE` |
| `UPSTREAM_UNAVAILABLE` | `no_stack_trace` | judged by the oracle above: a body carrying a stack trace is the leak whatever its status (a gateway's own `429` or `503` carries none); without one the answer says nothing and is recorded with its category. |
| `RATE_LIMITED` | `no_debug_field`, `no_leaky_header` | `NOT_VERIFIABLE/RATE_LIMITED` |
| `RATE_LIMITED` | `no_stack_trace` | judged by the oracle above: a body carrying a stack trace is the leak whatever its status (a gateway's own `429` or `503` carries none); without one the answer says nothing and is recorded with its category. |
| `SERVER_ERROR` | every sub-test | judged by the oracle above: a `500` is the error this test provokes, and its body is where a stack trace or a debug field shows: it is examined. |
| `NO_RESPONSE` | every sub-test | `NOT_VERIFIABLE/NO_RESPONSE` |

<!-- [[[end]]] -->

## 4. Validation

### 4.1 Oracle cases

<!-- [[[cog import generate_docs as g; cog.out(g.oracle_validation("6.1", page=cog.inFile)) ]]] -->

Every case of the oracle, produced on a lab and judged by the code: E1, [oracle validation](../../../experiments/README.md), campaign at commit `200ba46`. 15 of 15 produced cases gave the declared outcome; 0 no lab can produce.

| Case | Lab, how it is produced | Result |
|---|---|---|
| `no_stack_trace/VIOLATION/STACK_TRACE/FIRM` | forgejo-kong: a temporary route POST ~/api/v1/orgs$ (the first error probe) answers 500 itself with a body holding 'Caused by: java.lang.NullPointerException' | OK |
| `no_stack_trace/ENFORCED/NO_STACK_TRACE` | forgejo-kong: the lab as built: POST /api/v1/orgs is refused 403 by the token's scope, then POST /api/v1/markup parses the malformed body and answers 422 with no marker | OK |
| `no_stack_trace/NOT_VERIFIABLE/ERROR_NOT_PROVOKED` | forgejo-kong: a temporary regex route ~/api/v1/ for POST, PUT and PATCH whose pre-function answers 415 to a request whose body is the test's malformed JSON and passes every other request (the engine's login) to Forgejo, so none of the five writes parses it | OK |
| `no_stack_trace/NOT_APPLICABLE/NO_ERROR_PROBE` | forgejo-kong: the run reads a local copy of Forgejo's specification whose only path is GET /orgs (no write documented) | OK |
| `no_debug_field/VIOLATION/DEBUG_FIELD/FIRM` | forgejo-kong: a temporary route GET ~/api/v1/orgs$ (the sampled read) answers 200 itself with the object {"_debug": "info", "data": 1} | OK |
| `no_debug_field/ENFORCED/CLEAN` | forgejo-kong: the lab as built: GET /api/v1/orgs is served an array of organization objects with no debug-named field | OK |
| `no_debug_field/NOT_VERIFIABLE/NO_JSON_OBJECT` | forgejo-kong: a temporary route GET ~/api/v1/orgs$ answers 200 itself with the text/plain body 'ok', so no sampled read is served a JSON object | OK |
| `no_debug_field/NOT_APPLICABLE/NO_READ_ENDPOINT` | forgejo-kong: the run reads a local copy of Forgejo's specification whose only path is POST /markup (no GET or HEAD documented) | OK |
| `no_leaky_header/VIOLATION/LEAKY_HEADER/CERTAIN` | forgejo-kong: a temporary route GET ~/api/v1/orgs$ answers 200 itself with the header X-AspNet-Version: 4.0.30319 | OK |
| `no_leaky_header/VIOLATION/LEAKY_HEADER/FIRM` | forgejo-kong: a temporary route GET ~/api/v1/orgs$ whose post-function (header_filter, after the service's response-transformer) sets X-Powered-By: Express on Forgejo's answer | OK |
| `no_leaky_header/ENFORCED/CLEAN` | forgejo-kong: the lab as built: neither the sampled read's answer nor the error probes' carry a leaky header (the service's response-transformer removes X-Powered-By) | OK |
| `no_leaky_header/NOT_APPLICABLE/NO_READ_ENDPOINT` | forgejo-kong: the run reads a local copy of Forgejo's specification whose only path is POST /markup (no GET or HEAD documented) | OK |
| `*/NOT_VERIFIABLE/UPSTREAM_UNAVAILABLE` | forgejo-kong: a temporary route on the sampled read GET ~/api/v1/orgs$ answers 503 itself: no_debug_field and no_leaky_header have no usable answer | OK |
| `*/NOT_VERIFIABLE/RATE_LIMITED` | forgejo-kong: a temporary route on the sampled read GET ~/api/v1/orgs$ answers 429 itself | OK |
| `*/NOT_VERIFIABLE/NO_RESPONSE` | forgejo-kong: a temporary route on the sampled read GET ~/api/v1/orgs$ sleeps 7 s before proxying, past the run's read timeout of 5 s | OK |

<!-- [[[end]]] -->

### 4.2 Results on the labs

<!-- [[[cog import generate_docs as g; cog.out(g.lab_results("6.1", page=cog.inFile)) ]]] -->

Each lab as built, reset, every test run (the first of the runs): E2, [complete run](../../../experiments/README.md), campaign at commit `200ba46`. After each finding, where its fix goes: the service, the gateway, the service or the gateway, or the specification; set aside when it depends on where the tool runs from (not counted).

| Lab | Status | Findings (where each comes from), or why |
|---|---|---|
| forgejo-kong | PASS | 3 enforced. |
| crapi-kong | PASS | 3 enforced. |
| forgejo-apisix | PASS | 3 enforced. |

<!-- [[[end]]] -->

## 5. Limitations

- What counts as a stack trace is a list of markers (`src/tests/data/inspector_patterns.py`: Java, Python, Node.js,
  Ruby and PHP traces, the error messages of five database families) and a file-system path that starts a value
  (`"/app/main.py"`, `/usr/src/...`): a .NET or Go trace is caught only through such a path; a path inside a URL
  (`https://host/home/...`) and the generic `app/` and `at /` do not count.
- A `400` or `422` is taken as the application's parser error: one answered by a validation layer in front of it (a
  gateway's request validation) gives `NO_STACK_TRACE` although the application's error handling was not reached.
- An answer of an unavailable or throttled backend (`503`, `429`), or no answer, is not looked at for debug fields or
  headers (a read's, or an error probe's); with no usable answer the two sub-tests are `NOT_VERIFIABLE` with the reason of the answers left out.
- Detection is by keyword/field-name/header-name heuristics: an oddly-shaped leak is missed, a benign match is a
  FIRM (not CERTAIN) finding.
- The error is provoked with malformed JSON only, on up to five writes.
- A debug-named field documented in the operation's response schema is still reported (FIRM): the names are a list,
  not a comparison with the specification.
- The sample is one operation per service prefix, or the 8 shortest operations when no prefix is derived: a leak on
  an un-sampled endpoint is missed.

Other ways the guarantee can be violated, not verified here:

- **Leak on a specific input shape.** Malformed JSON is answered generically, but a type mismatch, a missing
  required field or an oversized payload reaches a code path whose error returns the exception detail. Only
  malformed JSON is sent; tests `4.4` (oversized body) and `ext.3.1` (generated invalid inputs) send such inputs but
  do not read the answer's body for a leak.
- **SQL error on a malformed parameter.** A quote in a query value makes the database fail, and its syntax error is
  returned. The provoked error's body is scanned for database error messages, but the only input sent is a
  malformed JSON body, which the parser rejects before any query runs: a quote in a parameter is an injection probe,
  and the tool sends no injection payload (as test `ext.3.1` states). A database message reaches the scan when the
  error the malformed body provokes comes from the database layer.
- **Credentials in a debug error page.** A debug mode's error page lists environment variables with keys and
  passwords: the page is caught by its stack trace, but the credentials in it are not looked for (test `6.4` looks
  for credentials on debug and configuration paths and in the gateway's configuration).
- **Debug error page on an unknown path or method.** A debug mode answers a `404` or `405` with the framework's
  page (Django lists every URL pattern): only the answers to malformed JSON on documented writes are scanned for a
  trace.
- **Differential information in authentication errors.** A different answer for "user not found" and "wrong
  password" enables username enumeration: test `1.7` (`account_enumeration`) checks it.

## 6. Sources

- OWASP API8:2023 Security Misconfiguration: https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/
- OWASP ASVS v5.0.0-13.4.2 (debug modes disabled), v5.0.0-13.4.6 (no version disclosure; Level 3): https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
- OWASP ASVS v5.0.0-16.5.1 (generic error message): https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md
- CWE-209 Generation of Error Message Containing Sensitive Information: https://cwe.mitre.org/data/definitions/209.html

## 7. Inputs

A sample of documented `GET` and `HEAD` operations, one per service prefix, or the 8 shortest operations when no
prefix is derived (`src/tests/helpers/sampling.py`), for the normal-response checks; up to five documented writes for the error provocation (malformed JSON), without path parameters first. user_a to reach authenticated
endpoints. The response-inspection helpers do the detection.

## 8. Outcomes

SKIP without user_a or a surface. FAIL on any leak; PASS when the provoked error and the sampled responses are
clean.

## 9. Findings

<!-- [[[cog import generate_docs as g; cog.out(g.finding_titles("6.1")) ]]] -->

- "Response carries a leaky header: <names>"
- "Response carries a debug field: <names>"
- "Error response leaks internal detail: <method> <path>"

<!-- [[[end]]] -->

Each has, as its proof, the response of the endpoint the finding names as its example. Each cites its own requirement: the stack trace ASVS v5.0.0-16.5.1, the debug field 13.4.2
(debug modes disabled), the header 13.4.6.

## 10. Effects on the target

`CHANGES_DATA`: sampled reads plus up to five requests with a malformed body (`{"apiguard": "unterminated`) to
documented writes, those without path parameters first (a parametric one to a random sibling path). No JSON parser
can build an object from it, so a `POST` creates nothing, and on the three labs nothing is created or changed. The
declaration is `CHANGES_DATA` all the same, because a non-parametric `PUT` or `PATCH` addresses an existing object
(a settings endpoint, for example), and a server that read an unparseable body as an empty one would replace it: what the test sends is a write, and the effects table an operator reads
before a production run says what is sent, not what a well-behaved server does with it. A write that accepts the
malformed body (`2xx`) is named in a note of the result (rule 7).

## 11. Per gateway

Independent of the adapter: the leak is the backend's (a stack trace, a debug field) or the stack's (a version
header, which the gateway should strip).

## 12. Configuration

None.

## 13. Remediation

Return a generic message with a correlation ID to the client and keep the detail in the server logs (ASVS
v5.0.0-16.5.1); strip version and `X-Powered-By` headers at the gateway (v5.0.0-13.4.6); remove debug fields from
production responses.
