# 0.4 Backend Reachable Without the Gateway

> **Audience:** analysts, contributors · **Source of truth:**
> [`src/tests/domain_0/test_0_4_backend_without_the_gateway.py`](../../../src/tests/domain_0/test_0_4_backend_without_the_gateway.py)

<!-- [[[cog import generate_docs as g; cog.out(g.test_header("0.4", page=cog.inFile)) ]]] -->

|  |  |
|---|---|
| Test ID | `0.4` |
| Name | Backend Reachable Without the Gateway |
| Domain | 0 - API Discovery and Inventory Management |
| Priority / strategy | P0 / WHITE_BOX |
| Effect | READ_ONLY |
| CWE | CWE-420 |
| Standards | `OWASP API8:2023`, `NIST SP 800-228, Section 4.1` |
| Tags | `inventory`, `gateway-routing` |
| Prerequisites | none |
| Needs | `GATEWAY` |
| Parameters | none |

<!-- [[[end]]] -->

**Same group:** tests `0.2` and `0.3`.

## 1. Guarantee

A backend the gateway routes to answers only through the gateway. A backend that answers directly is reachable
without any of the gateway's policies, so every guarantee the other tests verify through the gateway can be
skipped. NIST SP 800-228 section 4.1 says it of the centralized pattern: a gateway at the perimeter "can be
bypassed (e.g., via an attacker pivoting inside the perimeter), which in turn bypasses the policy checks that are
enforced by that gateway. This can be mitigated with techniques like service-to-service access policies that ensure
that applications only receive traffic via the centralized gateway".

A PASS promises only what the vantage point allows: from the network this run started on, the backend addresses the
gateway declares refused the connection or could not be reached (a timeout, no route). From a network with no route
to the backends' network this reflects routing, not a policy of the backend, and says nothing about a caller inside
the infrastructure. A refusal at the derived address alone (the target's host with the
backend's port) is not enough for a PASS. It promises nothing about another network, and nothing about what a backend would
answer once reached.

**How it is violated.**

- **Declared upstream address answers directly.** The address the gateway lists as its upstream, or an address it
  states it resolved it to, is reachable from the caller's network and something answers there: the gateway is only
  one of several ways in.
- **Published backend port.** The backend's own port is reachable on the target's host (a container that publishes
  it, a service bound to a routable interface): a caller speaks to the application with none of the gateway's
  controls.

## 2. Test

### 2.1 Sub-tests

| Sub-test | What it verifies |
|---|---|
| `backend_addresses` | **Declared upstream address answers directly**: each address the gateway declares, and each it states it resolved it to, asked the probe path; **Published backend port**: the target's own host with each backend's port, a finding only when it answers as the gateway does for the same path |

### 2.2 Preconditions and reference responses

The same request through the gateway is the reference: an address answering with the same shape is serving the same
application. No calibration: the question is reachability, not existence.

**The name is resolved before the request** (`socket.getaddrinfo`), because a transport error cannot tell a refused
connection from a name that does not exist, and that difference is the whole difference between "the backend
refuses us" and "we are not there to ask".

### 2.3 Probes

1. one `GET` of the probe path through the gateway. The probe path is chosen by a stated rule: of the documented
   paths with no parameters that the specification declares for `GET`, one without a security requirement first
   (the gateway then serves it rather than refusing it), then the shortest, the alphabetically first among equals,
   so that two runs on one target ask the same path;
2. for each backend, the candidate addresses:
   - **the address the gateway declares**: on Kong the name and port the operator configured, for an Upstream
     target or a Service pointing straight at a host (`forgejo:3000`); on APISIX the node already resolved by the
     Control API for a health-checked upstream (`172.21.0.4:3000`), the node as configured, by name, from the Admin
     API for any other upstream,
   - **the addresses the gateway states it resolved that name to**, declared as well: Kong gives them for an
     Upstream target only,
   - **the target's own host with that backend's port** (`localhost:8443` and `forgejo:3000` give
     `localhost:3000`): the common case of a backend whose port is published on the same machine as the gateway;
3. each candidate is asked the probe path with no credential, over `http` and, if that attempt fails on TLS or on
   the protocol, over `https`. The target's own address and port is never a candidate: that is the gateway.

## 3. Oracle

<!-- [[[cog import generate_docs as g; cog.out(g.oracle_table("0.4")) ]]] -->

| Case | Outcome / detail | Confidence |
|---|---|---|
| an address the gateway declares for a backend answers with the status, media type and body shape the gateway gives for the path | `VIOLATION/BACKEND_ANSWERS_DIRECTLY` | CERTAIN |
| the same, at the derived address (the target's host, the backend's port): it assumes that port is not another listener of the gateway itself | `VIOLATION/BACKEND_ANSWERS_DIRECTLY` | FIRM |
| an address the gateway declares answers unlike the gateway, or opens a connection whose answer cannot be read | `VIOLATION/ADDRESS_ANSWERS_DIRECTLY` | FIRM |
| a declared address refuses or times out, or the derived one does after the declared one did | `ENFORCED/BACKEND_UNREACHABLE` | - |
| the derived address (the target's host, the backend's port) refuses, but no declared address of that backend refused | `NOT_VERIFIABLE/DERIVED_REFUSAL_ONLY` | - |
| the probe path through the gateway gets the gateway's own no-route answer: nothing to compare a direct answer with (another gateway instance would answer the same) | `NOT_VERIFIABLE/PROBE_NOT_ROUTED` | - |
| a declared address fails the TLS handshake: a backend that requires the gateway's client certificate, or one whose certificate this run cannot verify (not told apart) | `NOT_VERIFIABLE/ANSWER_UNREAD` | - |
| a declared address answers `401` or `403` where the gateway serves the path: it asks a direct caller for what only the gateway carries | `NOT_VERIFIABLE/BACKEND_REFUSES_DIRECT` | - |
| the derived address answers unlike the gateway: another service | `NOT_APPLICABLE/ANOTHER_SERVICE` | - |
| the derived address answers, and the gateway itself refused the probe (`401`, `403`): the two cannot be compared | `NOT_VERIFIABLE/GATEWAY_REFUSED_PROBE` | - |
| a declared address is a loopback or link-local one: it means the gateway's own host, not reachable from here | `NOT_VERIFIABLE/GATEWAY_LOCAL_ADDRESS` | - |
| the candidate's name does not resolve where the run started | `NOT_VERIFIABLE/ADDRESS_NOT_RESOLVABLE` | - |
| a declared address has no port | `NOT_VERIFIABLE/ADDRESS_WITHOUT_PORT` | - |
| the gateway states no backend address | `NOT_VERIFIABLE/NO_BACKEND_ADDRESS` | - |
| the specification declares no `GET` path without parameters | `NOT_VERIFIABLE/NO_PROBE_PATH` | - |
| the gateway's adapter does not read its backends' targets | `NOT_APPLICABLE/ADDRESSES_NOT_SUPPORTED` | - |
| the gateway has its backends' targets, and they could not be read | `NOT_VERIFIABLE/CONCEPT_NOT_ACCESSIBLE` | - |

<!-- [[[end]]] -->

<!-- [[[cog import generate_docs as g; cog.out(g.uninformative_answers("0.4", page=cog.inFile)) ]]] -->

The answers that say nothing about the guarantee by themselves, one rule for every test ([assessment model](../../04-architecture/03-assessment-model.md#answers-that-say-nothing-about-the-guarantee)), generated from the code:

| Answer | Sub-tests | Outcome / detail |
|---|---|---|
| `UPSTREAM_UNAVAILABLE` | every sub-test | `NOT_VERIFIABLE/UPSTREAM_UNAVAILABLE` |
| `RATE_LIMITED` | every sub-test | `NOT_VERIFIABLE/RATE_LIMITED` |
| `SERVER_ERROR` | every sub-test | judged by the oracle above: a `500` through the gateway is the backend's own answer: a direct answer is matched against it like any other. |
| `NO_RESPONSE` | every sub-test | `NOT_VERIFIABLE/NO_RESPONSE` |

<!-- [[[end]]] -->

## 4. Validation

### 4.1 Oracle cases

<!-- [[[cog import generate_docs as g; cog.out(g.oracle_validation("0.4", page=cog.inFile)) ]]] -->

Every case of the oracle, produced on a lab and judged by the code: E1, [oracle validation](../../../experiments/README.md), campaign at commit `200ba46`. 16 of 16 produced cases gave the declared outcome; 4 no lab can produce.

| Case | Lab, how it is produced | Result |
|---|---|---|
| `backend_addresses/VIOLATION/BACKEND_ANSWERS_DIRECTLY/CERTAIN` | forgejo-kong: the lab as built: Kong declares forgejo:3000, states it resolved it to an IP of the lab network, and that IP answers the probe path GET /api/v1/orgs 200 with the shape Kong gives | OK |
| `backend_addresses/VIOLATION/BACKEND_ANSWERS_DIRECTLY/FIRM` | not producible (environment): at the derived address (the gateway host, the backend's port) to answer as the gateway does, that port would have to be another listener of the gateway itself, and no lab backend shares a port with its gateway | - |
| `backend_addresses/VIOLATION/ADDRESS_ANSWERS_DIRECTLY/FIRM` | crapi-kong: the lab as built: at the addresses Kong resolved crapi-identity:8080 and crapi-community:8087 to, the services answer the workshop probe path with their own 401/404, unlike the gateway | OK |
| `backend_addresses/ENFORCED/BACKEND_UNREACHABLE` | forgejo-kong: a temporary Kong upstream whose only target is 192.0.2.1:3999 (TEST-NET-1, nothing answers): the declared address refuses or times out, then the derived localhost:3999 refuses after it | OK |
| `backend_addresses/NOT_VERIFIABLE/DERIVED_REFUSAL_ONLY` | forgejo-kong: the lab as built: the derived localhost:3000 refuses, while the declared forgejo:3000 does not resolve and its resolved IP answers | OK |
| `backend_addresses/NOT_VERIFIABLE/PROBE_NOT_ROUTED` | forgejo-kong: forgejo-service keeps only its specification route, so the probe path GET /api/v1/orgs is unrouted: through the gateway it gets Kong's own no-route 404 | OK |
| `backend_addresses/NOT_VERIFIABLE/ANSWER_UNREAD` | not producible (environment): no lab backend fails the TLS handshake of the run (a backend that requires a client certificate, or one with a certificate the run cannot verify) | - |
| `backend_addresses/NOT_VERIFIABLE/BACKEND_REFUSES_DIRECT` | not producible (environment): a declared backend that answers 401 or 403 to a direct caller where the gateway serves the path exists on no lab (crAPI's services refuse the gateway's own probe path alike through the gateway) | - |
| `backend_addresses/NOT_APPLICABLE/ANOTHER_SERVICE` | crapi-kong: the lab as built, with forgejo-kong running too: the derived localhost:8000 (the workshop's port) answers with forgejo-kong's HTTP proxy, not like crAPI's gateway | OK |
| `backend_addresses/NOT_VERIFIABLE/GATEWAY_REFUSED_PROBE` | crapi-kong: key-auth (no consumer) on crAPI's workshop-service, so the gateway answers the probe path /workshop/api/mechanic/receive_report 401, while the derived localhost:8000 (forgejo-kong's HTTP proxy, running) answers | OK |
| `backend_addresses/NOT_VERIFIABLE/GATEWAY_LOCAL_ADDRESS` | forgejo-kong: a temporary Kong upstream whose only target is 127.0.0.1:3999: a loopback declared address | OK |
| `backend_addresses/NOT_VERIFIABLE/ADDRESS_NOT_RESOLVABLE` | forgejo-kong: the lab as built: Kong declares forgejo:3000, a name that does not resolve from the run host | OK |
| `backend_addresses/NOT_VERIFIABLE/ADDRESS_WITHOUT_PORT` | forgejo-apisix: a temporary APISIX upstream, without health checks, whose only node is written {host: forgejo, weight: 1} with no port: the adapter reads it from the Admin API as 'forgejo' | OK |
| `backend_addresses/NOT_VERIFIABLE/NO_BACKEND_ADDRESS` | forgejo-kong: forgejo-upstream emptied of its target, and a temporary route on the probe path GET ~/api/v1/orgs$ answering 200 itself; the specification read from a local copy: Kong states no backend address and still answers the probe | OK |
| `backend_addresses/NOT_VERIFIABLE/NO_PROBE_PATH` | forgejo-kong: the run reads a local copy of Forgejo's specification with every GET path without parameters removed | OK |
| `backend_addresses/NOT_APPLICABLE/ADDRESSES_NOT_SUPPORTED` | not producible (code): both supported adapters read the backends' targets (KongGatewayAdapter and ApisixGatewayAdapter override _read_target_health); only an adapter without it reaches this guard | - |
| `backend_addresses/NOT_VERIFIABLE/CONCEPT_NOT_ACCESSIBLE` | forgejo-kong: the run's gateway.admin.url points to a closed port | OK |
| `*/NOT_VERIFIABLE/UPSTREAM_UNAVAILABLE` | forgejo-kong: a temporary Kong route on the probe path GET ~/api/v1/orgs$ answers 503 itself | OK |
| `*/NOT_VERIFIABLE/RATE_LIMITED` | forgejo-kong: a temporary Kong route on the probe path GET ~/api/v1/orgs$ answers 429 itself | OK |
| `*/NOT_VERIFIABLE/NO_RESPONSE` | forgejo-kong: a temporary Kong route on the probe path GET ~/api/v1/orgs$ sleeps 7 s before proxying, and the run's read timeout is 5 s | OK |

<!-- [[[end]]] -->

### 4.2 Results on the labs

<!-- [[[cog import generate_docs as g; cog.out(g.lab_results("0.4", page=cog.inFile)) ]]] -->

Each lab as built, reset, every test run (the first of the runs): E2, [complete run](../../../experiments/README.md), campaign at commit `200ba46`. After each finding, where its fix goes: the service, the gateway, the service or the gateway, or the specification; set aside when it depends on where the tool runs from (not counted).

| Lab | Status | Findings (where each comes from), or why |
|---|---|---|
| forgejo-kong | FAIL | Backend answers without the gateway: 172.22.0.3:3000 (set aside) |
| crapi-kong | FAIL | Backend answers without the gateway: 172.19.0.8:8000 (set aside)<br>Backend answers without the gateway: 172.19.0.6:8080 (set aside)<br>Backend answers without the gateway: 172.19.0.7:8087 (set aside) |
| forgejo-apisix | FAIL | Backend answers without the gateway: 172.24.0.4:3000 (set aside) |

<!-- [[[end]]] -->

## 5. Limitations

- The verdict holds for the network the run started on, and the message says so.
- A hostname is tried as the gateway states it (`forgejo:3000`) and at the addresses the gateway states it resolved
  it to, when the gateway gives them (a Kong Upstream target); a name that does not resolve where the tool runs, with
  no resolved address, leaves that address `NOT_VERIFIABLE/ADDRESS_NOT_RESOLVABLE`; the derived address of the
  backend (the target's host with its port) is still tried.
- At a port of the target's host another service may be listening: such an answer is reported as another service,
  not as the backend.
- A gateway that rewrites the path before forwarding (stripping a prefix) makes the direct answer differ from the
  gateway's: at a declared address the finding is FIRM instead of CERTAIN.
- A backend that refuses a direct caller satisfies the guarantee, as NIST SP 800-228 section 4.1 names (service-to-service
  access policies, or proofs attached to the request): a declared address that answers `401` or `403` where the
  gateway serves the path, or fails the TLS handshake (a backend that requires the gateway's client certificate, or
  one whose certificate this run cannot verify: not told apart), is `NOT_VERIFIABLE` (`BACKEND_REFUSES_DIRECT`,
  `ANSWER_UNREAD`), not a finding: the test cannot tell the gateway's proof from a credential an attacker could
  hold. Whether the backend authenticates its callers (ASVS v5.0.0-13.2.1) is a different guarantee, which no test
  covers.
- When the probe path is not routed, the gateway answers it with its own no-route answer, which another instance
  of the gateway at a derived port would give too: the test is `NOT_VERIFIABLE` (`PROBE_NOT_ROUTED`). At the derived
  address a direct answer like the gateway's is FIRM, assuming that port is not another listener of the gateway.

Other ways the guarantee can be violated, not verified here:

- **Backend reachable from inside the infrastructure.** A backend unreachable from the run's network may be reached
  by an attacker pivoting inside the perimeter: the test asks only from where it runs.
- **Backend published on another host or port.** A backend exposed somewhere other than its declared addresses and
  the target's host with its own port is not found: no address is guessed.
- **Published port behind a path rewrite.** When the gateway strips a prefix before forwarding, the backend's
  answer at the target's host differs from the gateway's and reads as another service
  (`NOT_APPLICABLE/ANOTHER_SERVICE`), so a published port is not found there.
- **HTTPS backend on a published port.** HTTPS is tried only after a transport failure: a backend that speaks only
  HTTPS and answers a plain-HTTP request with `400`, or whose certificate the run cannot verify, reads as another
  service at the target's host.
- **Backend that accepts the connection and never answers.** A timeout counts as unreachable
  (`ENFORCED/BACKEND_UNREACHABLE`): the transport vocabulary has a single `timeout` and does not say whether the
  connection was ever accepted.

## 6. Sources

- OWASP API8:2023 Security Misconfiguration: https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/
- NIST SP 800-228 section 4.1: https://doi.org/10.6028/NIST.SP.800-228-upd1
- CWE-420 Unprotected Alternate Channel: https://cwe.mitre.org/data/definitions/420.html
- OWASP ASVS v5.0.0-13.2.1, cited in the limitations only: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md

## 7. Inputs

- the backend addresses the gateway declares (`target_health()`: the backend's name and its target address), through
  the need `GATEWAY`;
- the target's own host, from the base URL, combined with each backend's port: the second candidate, derived from
  what the gateway says rather than configured (rule 5);
- one documented path, asked at every address and through the gateway, for comparison.

## 8. Outcomes

SKIP when no gateway is configured (the need `GATEWAY`): without the backend addresses there is nothing to ask.

## 9. Findings

<!-- [[[cog import generate_docs as g; cog.out(g.finding_titles("0.4")) ]]] -->

- "Backend answers without the gateway: <address>"

<!-- [[[end]]] -->

`evidence_ref` the direct answer; the finding names the address and whether it is declared or derived.

## 10. Effects on the target

`READ_ONLY`: one request through the gateway and at most two per backend address. The requests go to the target's
own infrastructure and create nothing.

## 11. Per gateway

The two adapters give addresses of different kinds and the test treats both the same way: Kong gives the name and
port the operator configured (with its resolved addresses for an Upstream target, none for a Service pointing
straight at a host); APISIX gives the node already resolved for a health-checked upstream (Control API) and the node
as configured, by name, for any other (Admin API). An adapter that does not read backend addresses gives
`NOT_APPLICABLE/ADDRESSES_NOT_SUPPORTED`; addresses that cannot be read give
`NOT_VERIFIABLE/CONCEPT_NOT_ACCESSIBLE`.

## 12. Configuration

None: the derived candidate comes from what the gateway says (rule 5).

## 13. Remediation

Let the backend accept traffic only from the gateway (a network policy, a firewall rule, a service-level
authorization rule), and have the backend authenticate the gateway rather than trust its position.
