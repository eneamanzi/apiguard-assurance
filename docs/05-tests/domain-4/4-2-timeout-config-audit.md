# 4.2 Timeout Configuration Audit

> **Audience:** analysts, contributors · **Source of truth:**
> [`src/tests/domain_4/test_4_2_timeout_config_audit.py`](../../../src/tests/domain_4/test_4_2_timeout_config_audit.py)

<!-- [[[cog import generate_docs as g; cog.out(g.test_header("4.2", page=cog.inFile)) ]]] -->

|  |  |
|---|---|
| Test ID | `4.2` |
| Name | Timeout Configuration Audit -- Prevention of Resource Lock |
| Domain | 4 - Availability and Resilience |
| Priority / strategy | P1 / WHITE_BOX |
| Effect | READ_ONLY |
| CWE | CWE-400 |
| Standards | `OWASP API4:2023`, `NIST SP 800-204A, Section 4.3`, `OWASP ASVS v5.0.0-13.2.6` |
| Tags | `availability`, `timeout`, `resource-lock`, `white-box` |
| Prerequisites | none |
| Needs | `GATEWAY` |
| Parameters | [`tests.domain_4.test_4_2`](../../03-reference/01-configuration.md#testsdomain_4test_4_2) |

<!-- [[[end]]] -->

**Same group:** tests `4.1`, `4.3`, `4.4` (resource-consumption limits).

## 1. Guarantee

Every backend the gateway routes to has connect, read and write timeouts that are set and bounded, so that a
backend that stops answering releases the request within a known time. The threat (OWASP API4:2023, NIST SP 800-204A
section 4.3): without a bound, requests to a hanging dependency accumulate open connections and memory on the
gateway until its capacity is reached, and it stops serving everyone, including the endpoints that are healthy.

A PASS promises that every timeout the gateway applies towards its backends, set in the configuration or the
gateway's own default, is within the thresholds. It promises nothing about the application's own timeouts (its
connection pool, its outbound calls), which the admin plane does not show, and nothing about whether the gateway
honours the bound: no slow backend is simulated.

**How it is violated.**

- **Timeout above the bound.** The gateway's connect, read or write timeout towards a backend is set above its
  threshold, or left unset at a gateway default above it (60 s on Kong and under APISIX's nginx): a backend that
  hangs keeps a connection open per request for that long, and a steady flow of requests to it fills the gateway's
  capacity for every API behind it.
- **Unbounded timeout.** A timeout of `0`: the gateway waits on a hanging backend without any bound.

## 2. Test

### 2.1 Sub-tests

| Sub-test | What it verifies |
|---|---|
| `connect_timeout` | **Timeout above the bound** and **Unbounded timeout**, for the connect timeout of every backend and of every route that sets its own |
| `read_timeout` | **Timeout above the bound** and **Unbounded timeout**, for the read timeout |
| `write_timeout` | **Timeout above the bound** and **Unbounded timeout**, for the write (send) timeout: the time allowed between two writes |

### 2.2 Preconditions and reference responses

`Need.GATEWAY` (the Admin API). No reference responses: the configuration read is the evidence.

### 2.3 Probes

None: a configuration audit. The concept is read and pinned as evidence.

## 3. Oracle

Thresholds, from the methodology: `max_connect_timeout_ms` 5,000,
`max_read_timeout_ms` 30,000, `max_write_timeout_ms` 30,000. Each item gives one judgement in each sub-test, on its
own field:

<!-- [[[cog import generate_docs as g; cog.out(g.oracle_table("4.2")) ]]] -->

**`connect_timeout`**

| Case | Outcome / detail | Confidence |
|---|---|---|
| the connect_timeout of a backend or route is within its threshold | `ENFORCED/WITHIN_LIMIT` | - |
| it is set above its threshold | `VIOLATION/ABOVE_LIMIT` | CERTAIN |
| it is not set, and the gateway's default, which its adapter states, is above the threshold | `VIOLATION/ABOVE_LIMIT` | FIRM |
| it is `0`: the gateway sets no bound | `VIOLATION/UNBOUNDED` | CERTAIN |
| it is neither set nor stated as the gateway's default | `NOT_VERIFIABLE/NOT_STATED` | - |
| the gateway has the concept the test reads, and it could not be read (one rule for every test that reads one) | `NOT_VERIFIABLE/CONCEPT_NOT_ACCESSIBLE` | - |

**`read_timeout`**

| Case | Outcome / detail | Confidence |
|---|---|---|
| the read_timeout of a backend or route is within its threshold | `ENFORCED/WITHIN_LIMIT` | - |
| it is set above its threshold | `VIOLATION/ABOVE_LIMIT` | CERTAIN |
| it is not set, and the gateway's default, which its adapter states, is above the threshold | `VIOLATION/ABOVE_LIMIT` | FIRM |
| it is `0`: the gateway sets no bound | `VIOLATION/UNBOUNDED` | CERTAIN |
| it is neither set nor stated as the gateway's default | `NOT_VERIFIABLE/NOT_STATED` | - |
| the gateway has the concept the test reads, and it could not be read (one rule for every test that reads one) | `NOT_VERIFIABLE/CONCEPT_NOT_ACCESSIBLE` | - |

**`write_timeout`**

| Case | Outcome / detail | Confidence |
|---|---|---|
| the write_timeout of a backend or route is within its threshold | `ENFORCED/WITHIN_LIMIT` | - |
| it is set above its threshold | `VIOLATION/ABOVE_LIMIT` | CERTAIN |
| it is not set, and the gateway's default, which its adapter states, is above the threshold | `VIOLATION/ABOVE_LIMIT` | FIRM |
| it is `0`: the gateway sets no bound | `VIOLATION/UNBOUNDED` | CERTAIN |
| it is neither set nor stated as the gateway's default | `NOT_VERIFIABLE/NOT_STATED` | - |
| the gateway has the concept the test reads, and it could not be read (one rule for every test that reads one) | `NOT_VERIFIABLE/CONCEPT_NOT_ACCESSIBLE` | - |

<!-- [[[end]]] -->

A timeout the configuration does not set still has a value: the one the gateway applies by default. When the adapter
states it (the concept names the field in `defaulted`), it is judged like any other value. When it does not, the
value is unknown and nothing is concluded. `UNBOUNDED` is a `0` (no bound); "not configured" is an unset value,
judged at its default. Which branches can occur depends on the gateway (section 11).

## 4. Validation

### 4.1 Oracle cases

<!-- [[[cog import generate_docs as g; cog.out(g.oracle_validation("4.2", page=cog.inFile)) ]]] -->

Every case of the oracle, produced on a lab and judged by the code: E1, [oracle validation](../../../experiments/README.md), campaign at commit `200ba46`. 12 of 12 produced cases gave the declared outcome; 6 no lab can produce.

| Case | Lab, how it is produced | Result |
|---|---|---|
| `connect_timeout/ENFORCED/WITHIN_LIMIT` | forgejo-kong: the lab as built: forgejo-service and hmac-audit-dummy at 5,000 / 30,000 / 30,000 ms | OK |
| `connect_timeout/VIOLATION/ABOVE_LIMIT/CERTAIN` | forgejo-kong: the lab as built (connect_timeout 5,000 ms, stated by Kong as set), with the run's max_connect_timeout_ms lowered to 4,000 | OK |
| `connect_timeout/VIOLATION/ABOVE_LIMIT/FIRM` | forgejo-apisix: the timeout object removed from APISIX's forgejo-upstream: the adapter states nginx's 60 s default, named in defaulted | OK |
| `connect_timeout/VIOLATION/UNBOUNDED/CERTAIN` | not producible (gateway): Kong's schema forbids 0 ('value should be between 1 and 2147483646'), APISIX's too (exclusiveMinimum 0 on each timeout) | - |
| `connect_timeout/NOT_VERIFIABLE/NOT_STATED` | not producible (gateway): both adapters state a default: Kong reports its 60,000 ms defaults as if set, the APISIX adapter states nginx's 60 s | - |
| `connect_timeout/NOT_VERIFIABLE/CONCEPT_NOT_ACCESSIBLE` | forgejo-kong: the run's gateway.admin.url points to a closed port | OK |
| `read_timeout/ENFORCED/WITHIN_LIMIT` | forgejo-kong: the lab as built: read_timeout 30,000 ms on both services | OK |
| `read_timeout/VIOLATION/ABOVE_LIMIT/CERTAIN` | forgejo-kong: the lab as built (read_timeout 30,000 ms, stated by Kong as set), with the run's max_read_timeout_ms lowered to 20,000 | OK |
| `read_timeout/VIOLATION/ABOVE_LIMIT/FIRM` | forgejo-apisix: the timeout object removed from APISIX's forgejo-upstream: the adapter states nginx's 60 s default, named in defaulted | OK |
| `read_timeout/VIOLATION/UNBOUNDED/CERTAIN` | not producible (gateway): Kong's schema forbids 0 ('value should be between 1 and 2147483646'), APISIX's too (exclusiveMinimum 0 on each timeout) | - |
| `read_timeout/NOT_VERIFIABLE/NOT_STATED` | not producible (gateway): both adapters state a default: Kong reports its 60,000 ms defaults as if set, the APISIX adapter states nginx's 60 s | - |
| `read_timeout/NOT_VERIFIABLE/CONCEPT_NOT_ACCESSIBLE` | forgejo-kong: the run's gateway.admin.url points to a closed port | OK |
| `write_timeout/ENFORCED/WITHIN_LIMIT` | forgejo-kong: the lab as built: write_timeout 30,000 ms on both services | OK |
| `write_timeout/VIOLATION/ABOVE_LIMIT/CERTAIN` | forgejo-kong: the lab as built (write_timeout 30,000 ms, stated by Kong as set), with the run's max_write_timeout_ms lowered to 20,000 | OK |
| `write_timeout/VIOLATION/ABOVE_LIMIT/FIRM` | forgejo-apisix: the timeout object removed from APISIX's forgejo-upstream: the adapter states nginx's 60 s default, named in defaulted | OK |
| `write_timeout/VIOLATION/UNBOUNDED/CERTAIN` | not producible (gateway): Kong's schema forbids 0 ('value should be between 1 and 2147483646'), APISIX's too (exclusiveMinimum 0 on each timeout) | - |
| `write_timeout/NOT_VERIFIABLE/NOT_STATED` | not producible (gateway): both adapters state a default: Kong reports its 60,000 ms defaults as if set, the APISIX adapter states nginx's 60 s | - |
| `write_timeout/NOT_VERIFIABLE/CONCEPT_NOT_ACCESSIBLE` | forgejo-kong: the run's gateway.admin.url points to a closed port | OK |

<!-- [[[end]]] -->

### 4.2 Results on the labs

<!-- [[[cog import generate_docs as g; cog.out(g.lab_results("4.2", page=cog.inFile)) ]]] -->

Each lab as built, reset, every test run (the first of the runs): E2, [complete run](../../../experiments/README.md), campaign at commit `200ba46`. After each finding, where its fix goes: the service, the gateway, the service or the gateway, or the specification; set aside when it depends on where the tool runs from (not counted).

| Lab | Status | Findings (where each comes from), or why |
|---|---|---|
| forgejo-kong | PASS | 6 enforced. 2 backend(s) or route(s) read from the gateway. |
| crapi-kong | PASS | 12 enforced. 4 backend(s) or route(s) read from the gateway. |
| forgejo-apisix | PASS | 3 enforced. 1 backend(s) or route(s) read from the gateway. |

<!-- [[[end]]] -->

## 5. Limitations

- The thresholds are the methodology's, not the target's: a backend that legitimately needs longer is a finding
  until the parameter is raised and the deviation documented.
- Every backend the gateway states is judged, also one that no route reaches: its timeouts hold no worker until a
  route uses it, and its finding is about the configuration only. The same holds for a backend whose routes all set
  their own timeouts (an APISIX route's `timeout` replaces its upstream's), and for a disabled service or route.
- The read and write timeouts bound the time between two successive reads or writes (Kong, nginx), not the whole
  response: a backend that sends a little data before each timeout expires holds the request without limit. A bound
  on the total time is not read.
- The gateway retries a failed attempt (Kong's `retries`, 5 by default; APISIX's `retries`), so a request can wait
  up to the timeout times the attempts: the number of retries is not read.

Other ways the guarantee can be violated, not verified here:

- **No timeout on a database query.** A query that hangs on lock contention blocks an application thread per
  request until the pool is exhausted: it is the application's configuration or code, which the gateway's admin
  plane does not show.
- **External API call without a timeout.** An outbound call to a service that does not answer holds the request for
  the client library's default, often 60 s or more: the application's code, not visible either.
- **Bound configured and not honoured.** The gateway is told to stop waiting and does not: nothing is verified
  behaviourally, since that needs a backend made slow (a staging action).

## 6. Sources

- OWASP API4:2023 Unrestricted Resource Consumption: https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/
- NIST SP 800-204A section 4.3 (recommendation SM-DR9: retries, timeouts, circuit breakers configured for access to external resources; no numeric value anywhere in the document): https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-204A.pdf
- OWASP ASVS v5.0.0-13.2.6 (connections to separate services follow their documented configuration, connection timeouts among it; Level 3): https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
- CWE-400 Uncontrolled Resource Consumption: https://cwe.mitre.org/data/definitions/400.html

## 7. Inputs

One gateway concept read through the adapter: `backend_timeouts` (`src/core/gateway/`). One item per backend (a Kong
service) or per route that overrides its backend's timeouts (APISIX). No request is sent to the API.

## 8. Outcomes

SKIP without a gateway adapter, when the gateway has no such concept, or when no backend is registered.
INCONCLUSIVE when the Admin API cannot be read: `CONCEPT_NOT_ACCESSIBLE` on every sub-test. FAIL on any violation, one finding each. PASS otherwise; on Kong and APISIX always
with `coverage: complete`, since both adapters state every timeout (section 11); a field an adapter does not state
is `NOT_STATED` and makes the PASS partial.

## 9. Findings

<!-- [[[cog import generate_docs as g; cog.out(g.finding_titles("4.2")) ]]] -->

- "No timeout: <label> unbounded on <subject>"
- "Timeout Exceeds Oracle Threshold: <label> = <value_ms> ms on <subject>"

<!-- [[[end]]] -->

One per field above the threshold or unbounded; `<subject>` is "service '<name>'" (a backend) or "route '<name>'".
The `evidence_ref` of each is the pinned `backend_timeouts` artifact, not an HTTP transaction.

## 10. Effects on the target

`READ_ONLY`: read-only calls to the gateway's Admin API, nothing sent to the API.

## 11. Per gateway

**Kong** always states the three timeouts: a service that omits them is served with Kong's own defaults of
60,000 ms each, which the Admin API reports as if they had been set. So `NOT_STATED` cannot occur on Kong, and
`UNBOUNDED` cannot either, because Kong's schema refuses `0` (`value should be between 1 and 2147483646`). The
practical consequence is the opposite of a gap: a Kong service left at its defaults **fails** this test, since
60,000 ms is above all three thresholds.

**APISIX** states the timeouts of an upstream, or of a route that overrides them, and omits the field when it is not
configured. APISIX then sets no timeout at all (`apisix/balancer.lua` sets them only from a route's or an upstream's
`timeout`, read in the lab's container), so nginx's own proxy timeouts apply, at their default of 60 s
(nginx.org, `proxy_connect_timeout`, `proxy_send_timeout`, `proxy_read_timeout`). The adapter states that default
and names the field in `defaulted`: an unset APISIX timeout is an `ABOVE_LIMIT` violation at FIRM. `NOT_STATED`
cannot occur on either supported gateway; it is there for an adapter that does not know its gateway's default.

## 12. Configuration

<!-- [[[cog import generate_docs as g; cog.out(g.test_params("4.2", page=cog.inFile)) ]]] -->

Section [`tests.domain_4.test_4_2`](../../03-reference/01-configuration.md#testsdomain_4test_4_2) of `config.yaml`:

| Key | Type | Default | Description |
|---|---|---|---|
| `max_connect_timeout_ms` | int ≥1 | `5000` | Maximum acceptable backend connect timeout of a gateway service, in milliseconds. Methodology oracle: connect_timeout <= 5 000 ms (no standard sets a value). Services with a higher value will produce a FAIL finding. |
| `max_read_timeout_ms` | int ≥1 | `30000` | Maximum acceptable backend read timeout of a gateway service, in milliseconds. Methodology oracle: read_timeout <= 30 000 ms (no standard sets a value). Services with a higher value will produce a FAIL finding. |
| `max_write_timeout_ms` | int ≥1 | `30000` | Maximum acceptable backend write (send) timeout of a gateway service, in milliseconds. Methodology oracle: write_timeout <= 30 000 ms. Services with a higher value will produce a FAIL finding. |

<!-- [[[end]]] -->

Raise one only when the target is deliberately configured with a longer timeout and the deviation is an accepted,
documented risk.

## 13. Remediation

Set connect, read and write timeouts explicitly on every backend, within the thresholds (connect at most 5 s, read
and write at most 30 s), instead of relying on the gateway's defaults: on Kong those defaults are 60 s and leave a
failing backend holding a worker for a minute per request (OWASP API4:2023, NIST SP 800-204A section 4.3).
