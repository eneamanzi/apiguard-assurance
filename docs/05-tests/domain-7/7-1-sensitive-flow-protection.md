# 7.1 Sensitive Business Flow Protection

> **Audience:** analysts, contributors · **Source of truth:**
> [`src/tests/domain_7/test_7_1_sensitive_flow_protection.py`](../../../src/tests/domain_7/test_7_1_sensitive_flow_protection.py)

<!-- [[[cog import generate_docs as g; cog.out(g.test_header("7.1", page=cog.inFile)) ]]] -->

|  |  |
|---|---|
| Test ID | `7.1` |
| Name | Sensitive Business Flow Protection |
| Domain | 7 - Business Logic and Sensitive Flows |
| Priority / strategy | P1 / BLACK_BOX |
| Effect | CHANGES_DATA |
| CWE | CWE-799 |
| Standards | `OWASP API6:2023`, `OWASP ASVS v5.0.0-2.4.1` |
| Tags | `business-logic`, `anti-automation` |
| Prerequisites | none |
| Needs | `sensitive_flow`, `GATEWAY` (optional) |
| Parameters | [`tests.domain_7.test_7_1`](../../03-reference/01-configuration.md#testsdomain_7test_7_1) |

<!-- [[[end]]] -->

**Same group:** tests `7.2`, `7.3`, `7.4` (business logic and advanced threats).

## 1. Guarantee

A high-value business flow (OTP request, coupon redemption, sign-up, password reset) resists automated abuse: the
server throws an anti-automation control in the way (a CAPTCHA or human-verification challenge, or an aggressive
throttle). A PASS promises a burst of submissions met such a control. The threat (OWASP API6:2023): a script drives
the flow at machine speed for mass sign-up, OTP flooding or coupon draining. Distinct from infrastructure rate
limiting (test `4.1`): a bot can stay within generic limits and still abuse one flow.

**How it is violated.**

- **No anti-automation control on the flow.** The flow accepts submission after submission with no throttle and no
  challenge: a script tests stolen cards on a payment flow, creates accounts in bulk on a sign-up flow, or floods a
  victim's phone or inbox through an OTP or password-reset flow.

## 2. Test

### 2.1 Sub-tests

| Sub-test | What it verifies |
|---|---|
| `anti_automation_present` | **No anti-automation control on the flow**: the configured flow, submitted `burst_size` times identically, meets a `429` (or, with a gateway configured, the refusal status of its rate limit for the flow's route, as APISIX's `503`) or a challenge (a CAPTCHA in the body, a WAF challenge header); a flow that refuses a repeated submission (a sign-up refusing a duplicate account) gives `REFUSED_AFTER_SERVED` |

### 2.2 Preconditions and reference responses

None beyond the flow being reachable. There is no reference response: the burst is judged on whether a control
appears within it. A `429` counts only after an earlier submission got another answer (a `429` to the first one
may come from a budget earlier traffic filled: `THROTTLED_BEFORE_FLOW`); an answer that says nothing (a `502`) is
tolerated when it stands alone between answers that say something, and three in a row end the judgement.

### 2.3 Probes

Up to `burst_size` identical submissions of the flow, stopping at the first control. Effect `CHANGES_DATA`: the burst
drives the real flow (announce it on a shared target); the burst is kept small.

## 3. Oracle

<!-- [[[cog import generate_docs as g; cog.out(g.oracle_table("7.1")) ]]] -->

| Case | Outcome / detail | Confidence |
|---|---|---|
| a `429` after an earlier submission got another answer, or, after a submission that was served, the refusal status of a rate limit the gateway states for the flow's route (APISIX's `503` by default) | `ENFORCED/ANTI_AUTOMATION_THROTTLE` | - |
| a `429` to the first submission: the burst did not trigger the limit (a budget earlier traffic filled answers it), so nothing is known of a throttle on the flow | `NOT_VERIFIABLE/THROTTLED_BEFORE_FLOW` | - |
| a challenge: a WAF's challenge header on any answer, or a `400`, `401`, `403`, `409`, `422` asking for a CAPTCHA (words such as `challenge` or `too many` only after a submission was served) | `ENFORCED/ANTI_AUTOMATION_CHALLENGE` | - |
| every submission of the burst that said something answered `2xx`, no throttle and no challenge: accepted, which does not show that none was throttled silently | `VIOLATION/NO_ANTI_AUTOMATION` | FIRM |
| the first submission was refused without a challenge: the burst did not exercise the flow | `NOT_VERIFIABLE/FLOW_NOT_ACCEPTED` | - |
| served, then refused without a `429` or a challenge: an unrecognised throttle or a business refusal | `NOT_VERIFIABLE/REFUSED_AFTER_SERVED` | - |

<!-- [[[end]]] -->

<!-- [[[cog import generate_docs as g; cog.out(g.uninformative_answers("7.1", page=cog.inFile)) ]]] -->

The answers that say nothing about the guarantee by themselves, one rule for every test ([assessment model](../../04-architecture/03-assessment-model.md#answers-that-say-nothing-about-the-guarantee)), generated from the code:

| Answer | Sub-tests | Outcome / detail |
|---|---|---|
| `UPSTREAM_UNAVAILABLE` | every sub-test | `NOT_VERIFIABLE/UPSTREAM_UNAVAILABLE` |
| `RATE_LIMITED` | every sub-test | judged by the oracle above: a `429` is the anti-automation throttle this test looks for (`ANTI_AUTOMATION_THROTTLE`). |
| `SERVER_ERROR` | every sub-test | `NOT_VERIFIABLE/SERVER_ERROR` |
| `NO_RESPONSE` | every sub-test | `NOT_VERIFIABLE/NO_RESPONSE` |

<!-- [[[end]]] -->

## 4. Validation

### 4.1 Oracle cases

<!-- [[[cog import generate_docs as g; cog.out(g.oracle_validation("7.1", page=cog.inFile)) ]]] -->

Every case of the oracle, produced on a lab and judged by the code: E1, [oracle validation](../../../experiments/README.md), campaign at commit `200ba46`. 9 of 9 produced cases gave the declared outcome; 0 no lab can produce.

| Case | Lab, how it is produced | Result |
|---|---|---|
| `anti_automation_present/ENFORCED/ANTI_AUTOMATION_THROTTLE` | forgejo-kong: the scratch flow POST /api/v1/markdown as user_a, with rate-limiting minute 5, policy local, on a route POST ~/api/v1/markdown$: five served, the sixth 429 | OK |
| `anti_automation_present/NOT_VERIFIABLE/THROTTLED_BEFORE_FLOW` | forgejo-kong: the scratch flow POST /api/v1/markdown as user_a on a route POST ~/api/v1/markdown$ whose pre-function answers every submission 429: the first one is a 429 | OK |
| `anti_automation_present/ENFORCED/ANTI_AUTOMATION_CHALLENGE` | forgejo-kong: the scratch flow POST /api/v1/markdown as user_a, on which a route answers 202 with x-amzn-waf-action: challenge at the first submission | OK |
| `anti_automation_present/VIOLATION/NO_ANTI_AUTOMATION/FIRM` | crapi-kong: the lab as built: 12 POST /identity/api/auth/forget-password, all accepted, no throttle and no challenge | OK |
| `anti_automation_present/NOT_VERIFIABLE/FLOW_NOT_ACCEPTED` | forgejo-kong: a scratch flow POST /api/v1/orgs with no role: Forgejo answers every submission 401, nothing is created | OK |
| `anti_automation_present/NOT_VERIFIABLE/REFUSED_AFTER_SERVED` | forgejo-kong: the scratch flow POST /api/v1/markdown as user_a, on a route whose pre-function lets the first three submissions reach Forgejo and answers the next ones 403 with no challenge words | OK |
| `*/NOT_VERIFIABLE/UPSTREAM_UNAVAILABLE` | forgejo-kong: the scratch flow POST /api/v1/markdown as user_a, on a route whose pre-function lets the first three submissions reach Forgejo and answers the next ones 503 | OK |
| `*/NOT_VERIFIABLE/SERVER_ERROR` | forgejo-kong: the scratch flow POST /api/v1/markdown as user_a, on a route whose pre-function lets the first three submissions reach Forgejo and answers the next ones 500 | OK |
| `*/NOT_VERIFIABLE/NO_RESPONSE` | forgejo-kong: the scratch flow POST /api/v1/markdown as user_a, on a route whose pre-function lets the first three submissions reach Forgejo and makes the next ones wait 7 s, with the run's target.read_timeout 5.0 | OK |

<!-- [[[end]]] -->

### 4.2 Results on the labs

<!-- [[[cog import generate_docs as g; cog.out(g.lab_results("7.1", page=cog.inFile)) ]]] -->

Each lab as built, reset, every test run (the first of the runs): E2, [complete run](../../../experiments/README.md), campaign at commit `200ba46`. After each finding, where its fix goes: the service, the gateway, the service or the gateway, or the specification; set aside when it depends on where the tool runs from (not counted).

| Lab | Status | Findings (where each comes from), or why |
|---|---|---|
| forgejo-kong | FAIL | No anti-automation control on POST /api/v1/repos/user-a/test-repo/issues (service-or-gateway) |
| crapi-kong | FAIL | No anti-automation control on POST /identity/api/auth/forget-password (service-or-gateway) |
| forgejo-apisix | FAIL | No anti-automation control on POST /api/v1/repos/user-a/test-repo/issues (service-or-gateway) |

<!-- [[[end]]] -->

## 5. Limitations

- The burst is small and sequential: a control that triggers only after more than `burst_size` attempts, or a
  per-hour cap, is not seen, and the test reports no control.
- The kind of control is inferred from the status and body keywords: a challenge in a `2xx` answer (other than the
  AWS WAF and Cloudflare challenge headers), or a challenge body without the known words, reads as no control, and a
  burst of such answers is reported `NO_ANTI_AUTOMATION`.
- A `429` counts whatever limit sent it, after the first submission: a generic limit of the gateway (a few requests a
  second, a general budget) is a PASS as much as a throttle on the flow; the test does not tell them apart, nor
  read the limit's window.
- A throttle that slows the answers instead of refusing them (a growing delay) is not recognised: the burst is too
  short to measure a baseline, and the test reports no control.
- Every submission of the burst carries the same body: a flow that refuses a repeated submission (a sign-up refusing
  a duplicate account, a payment refusing a reused card) answers it as a business refusal, and the test ends
  `NOT_VERIFIABLE/REFUSED_AFTER_SERVED`.
- An acceptance (`2xx`) is not proof the flow ran each time: the finding says so.

Other ways the guarantee can be violated, not verified here:

- **Slow automation.** A bot that stays under the flow's control (one card a minute) still abuses it: the test
  sees whether a control appears within a short burst, not whether its threshold suits the flow's value.
- **CAPTCHA not verified.** The flow asks for a CAPTCHA token but the server does not verify it with the provider:
  the burst sends no token, valid or forged, so the presence of a challenge counts, not its verification.
- **Unverified accounts usable.** Accounts work before their email address is confirmed: it needs an account
  created and a login attempted before confirmation, a flow the test does not drive.
- **Repeated sign-ups from one device.** No device or behavioural tracking: the burst repeats one identical
  submission, it does not vary identities or carry device signals.

## 6. Sources

- OWASP API6:2023 Unrestricted Access to Sensitive Business Flows: https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/
- OWASP ASVS v5.0.0-2.4.1 (anti-automation controls): https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md
- CWE-799 Improper Control of Interaction Frequency: https://cwe.mitre.org/data/definitions/799.html

## 7. Inputs

`sensitive_flow` (no default): `path`, `method` (default `POST`), an optional `body`, and an optional `role` (omit
for an anonymous flow, the common case). `burst_size` (default 12) bounds the burst.

## 8. Outcomes

SKIP without `sensitive_flow`. FAIL when every submission was accepted (`2xx`) with no control; INCONCLUSIVE when
the flow refused or could not serve the burst; PASS when a throttle or a challenge is met.

## 9. Findings

<!-- [[[cog import generate_docs as g; cog.out(g.finding_titles("7.1")) ]]] -->

- "No anti-automation control on <method> <path>"

<!-- [[[end]]] -->

`evidence_ref` the burst's last request.

## 10. Effects on the target

`CHANGES_DATA`: a small burst of the real flow (e.g. password-reset requests trigger OTP mail). The test creates no
object of its own; each accepted submission has the flow's effect (an account, a redemption), not removed, and is
named in a note of the result (rule 7).

## 11. Per gateway

The control is observed from outside. With a gateway configured, the refusal status of the rate limits of the routes
that may serve the flow (test 4.1's route matching) is also read: APISIX refuses with `503` by default, which would
otherwise read as an unavailable backend.

## 12. Configuration

<!-- [[[cog import generate_docs as g; cog.out(g.test_params("7.1", page=cog.inFile)) ]]] -->

Section [`tests.domain_7.test_7_1`](../../03-reference/01-configuration.md#testsdomain_7test_7_1) of `config.yaml`:

| Key | Type | Default | Description |
|---|---|---|---|
| `sensitive_flow` | object \| null | none, **needed to run** | The sensitive business flow to probe for an anti-automation control (a CAPTCHA, a human-verification challenge, an aggressive throttle). No default: unset, the engine records the test as SKIP before it runs. |
| `sensitive_flow.path` | string | required | Path of the sensitive flow. |
| `sensitive_flow.method` | string | `POST` | HTTP method of the flow (default POST). |
| `sensitive_flow.body` | object \| null | none | JSON body submitted on every request (optional). |
| `sensitive_flow.role` | string \| null | none | Role whose credential drives the flow. Omit for an anonymous flow (sign-up, OTP request, password reset), the common case. |
| `burst_size` | int ≥2 | `12` | How many identical submissions the burst sends before concluding there is no anti-automation control. Kept small: the burst drives the real flow. |

<!-- [[[end]]] -->

## 13. Remediation

Put an anti-automation control on the flow: a CAPTCHA or human-verification challenge after a few attempts, or a
step-up, plus a flow-specific throttle keyed to the authenticated user and the real connection (OWASP API6:2023,
ASVS v5.0.0-2.4.1).
