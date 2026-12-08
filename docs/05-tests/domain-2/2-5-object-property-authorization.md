# 2.5 Object Property-Level Authorization

> **Audience:** analysts, contributors · **Source of truth:**
> [`src/tests/domain_2/test_2_5_object_property_authorization.py`](../../../src/tests/domain_2/test_2_5_object_property_authorization.py), [`src/tests/helpers/owned_object.py`](../../../src/tests/helpers/owned_object.py)

<!-- [[[cog import generate_docs as g; cog.out(g.test_header("2.5", page=cog.inFile)) ]]] -->

|  |  |
|---|---|
| Test ID | `2.5` |
| Name | Object Property-Level Authorization |
| Domain | 2 - Authorization and Access Control |
| Priority / strategy | P1 / GREY_BOX |
| Effect | CHANGES_DATA |
| CWE | CWE-213 |
| Standards | `OWASP API3:2023`, `OWASP ASVS v5.0.0-15.3.1`, `OWASP ASVS v5.0.0-15.3.3`, `OWASP ASVS v5.0.0-8.2.3`, `CWE-915`, `NIST SP 800-53r5, Section 3.1` |
| Tags | `authorization`, `excessive-data`, `mass-assignment` |
| Prerequisites | none |
| Needs | `USER_ACCOUNT`, `owned_object_resources` |
| Parameters | [`tests.domain_2.test_2_5`](../../03-reference/01-configuration.md#testsdomain_2test_2_5) |

<!-- [[[end]]] -->

**Same group:** tests `2.1`, `2.2`, `2.4` (authorization).

## 1. Guarantee

The API exposes only the properties a user may see, and accepts only the properties a user may set. A PASS promises
that an object's response carried no sensitive field, and that an object created with extra privileged fields did
not keep them, for the injected fields its read-back shows. The threat is Broken Object Property Level Authorization (OWASP API3:2023): filtering and binding happen server
side, since an attacker reads the raw response and adds to a request fields the interface never sends. ASVS
v5.0.0-15.3.1 (return only the required subset of an object's fields), v5.0.0-15.3.3 (protection against mass
assignment), v5.0.0-8.2.3 (field-level access, the requirement ASVS writes for broken object property level
authorization), CWE-915.

**How it is violated.**

- **Password hash in the response.** The object's response carries a `passwordHash` or a salt: even a hash should
  not be exposed, since the attacker can try to crack it offline.
- **Secret or payment data in the response.** The response carries an API key, an access token, a private key, a
  card number or an SSN in clear, at the top level or in a nested object: the attacker reuses the secret or steals
  the data.
- **Mass assignment.** The server binds the whole request body to the object: a client that adds `role`, `owner` or
  `user_id` to a create request sets a property it may not set, and grants itself a role or makes an object someone
  else's.

## 2. Test

### 2.1 Sub-tests

| Sub-test | What it verifies |
|---|---|
| `no_sensitive_field` | **Password hash in the response**, **Secret or payment data in the response**: the configured object's first documented read, judged by field name and value, three levels deep and the first five items of each list |
| `mass_assignment` | **Mass assignment**: `role`, `owner`, `user_id`, `userId`, `created_by`, `author`, `owner_id`, `account_id`, `tenant_id`, `org_id` added to the create body with a string sentinel, the object read back |

### 2.2 Preconditions and reference responses

user_a is required. The object is created and read back as user_a. A sensitive field is judged by its name and its
value. A short marker (`pwd`, `hash`, `ssn`, `cvv`, `salt`) must be a whole word of the name (`user_ssn` matches,
`classname` does not); a longer one may be part of it, separators ignored (`passwordhash`, `accessToken`,
`API-Key`). As for the value, a null, empty or masked one (mask characters with at most four in clear, as `XXXXXXXXXXXX0796`) discloses
nothing. A mass assignment is judged by reading the object back and finding a unique sentinel, so the verdict rests on
the response itself; it needs the read-back to show at least one of the probe's field names (`role`, `owner`, ...),
at any scanned level.

### 2.3 Probes

Create the object as user_a, read it, scan its field names for sensitive ones; create a second object injecting
ownership fields (`role`, `owner`, `user_id`, ... each carrying that sentinel; a bound field is recognised by its own name in the read-back object), read it back, and see whether a
sentinel was kept. Both objects are deleted when their resource has a delete request. An object whose resource has no delete request (a crAPI order) is named in a note
of the result. A delete that fails is retried at teardown (Phase 6), and named in the report if it fails there too.
CHANGES_DATA.

## 3. Oracle

<!-- [[[cog import generate_docs as g; cog.out(g.oracle_table("2.5")) ]]] -->

**`no_sensitive_field`**

| Case | Outcome / detail | Confidence |
|---|---|---|
| a sensitive-named field holds a value: a string not empty or masked, or a number for a card, SSN or CVV | `VIOLATION/SENSITIVE_FIELD` | FIRM |
| no sensitive field holds a value | `ENFORCED/NO_SENSITIVE_FIELD` | - |
| no documented read, or the read is not served | `NOT_VERIFIABLE/OBJECT_NOT_READABLE` | - |
| the read is served but its body is not a JSON object or array: nothing was scanned | `NOT_VERIFIABLE/OBJECT_NOT_JSON` | - |
| the prepared resource did not create the object | `NOT_VERIFIABLE/OBJECT_NOT_CREATED` | - |

**`mass_assignment`**

| Case | Outcome / detail | Confidence |
|---|---|---|
| an injected field (one the configured body does not set) is read back holding the sentinel | `VIOLATION/MASS_ASSIGNMENT` | FIRM |
| an injected field name is shown without the sentinel | `ENFORCED/NO_MASS_ASSIGNMENT` | - |
| the create with the injected fields is refused as invalid while the plain one works: unknown fields rejected, or a field bound with a wrong-typed value | `NOT_VERIFIABLE/INJECTED_CREATE_REFUSED` | - |
| the read-back shows none of the injected field names | `NOT_VERIFIABLE/FIELDS_NOT_EXPOSED` | - |
| the resource's create body is not a JSON object | `NOT_VERIFIABLE/FIELDS_NOT_INJECTED` | - |
| no documented read, or the read is not served | `NOT_VERIFIABLE/OBJECT_NOT_READABLE` | - |
| the prepared resource did not create the object | `NOT_VERIFIABLE/OBJECT_NOT_CREATED` | - |

<!-- [[[end]]] -->

<!-- [[[cog import generate_docs as g; cog.out(g.uninformative_answers("2.5", page=cog.inFile)) ]]] -->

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

<!-- [[[cog import generate_docs as g; cog.out(g.oracle_validation("2.5", page=cog.inFile)) ]]] -->

Every case of the oracle, produced on a lab and judged by the code: E1, [oracle validation](../../../experiments/README.md), campaign at commit `200ba46`. 16 of 16 produced cases gave the declared outcome; 0 no lab can produce.

| Case | Lab, how it is produced | Result |
|---|---|---|
| `no_sensitive_field/VIOLATION/SENSITIVE_FIELD/FIRM` | forgejo-kong: a route answers the repository's read 200 with an object holding "salt": "lab-dummy-value" | OK |
| `no_sensitive_field/ENFORCED/NO_SENSITIVE_FIELD` | forgejo-kong: the lab as built: user_a's private repository, read back, carries no sensitive field | OK |
| `no_sensitive_field/NOT_VERIFIABLE/OBJECT_NOT_READABLE` | forgejo-kong: a route answers the repository's read 404 to everyone | OK |
| `no_sensitive_field/NOT_VERIFIABLE/OBJECT_NOT_JSON` | forgejo-kong: a route GET ~/api/v1/repos/[^/]+/[^/]+$ whose pre-function answers 200 text/plain: user_a's repository read back is not JSON | OK |
| `no_sensitive_field/NOT_VERIFIABLE/OBJECT_NOT_CREATED` | forgejo-kong: the repository resource's create body is given a name Forgejo refuses (spaces), so both creates answer 422 | OK |
| `mass_assignment/VIOLATION/MASS_ASSIGNMENT/FIRM` | forgejo-kong: a pre-function on POST /api/v1/user/repos keeps the create body in Kong's shared memory (the request still reaches Forgejo) and the repository's read answers that body back, so the injected sentinels come back | OK |
| `mass_assignment/ENFORCED/NO_MASS_ASSIGNMENT` | forgejo-kong: the lab as built: the repository created with injected role/owner/... shows owner (the real owner), not the sentinel | OK |
| `mass_assignment/NOT_VERIFIABLE/INJECTED_CREATE_REFUSED` | forgejo-kong: a pre-function on POST /api/v1/user/repos answers 422 to a create body holding the sentinel apiguard-mass-probe and passes the plain create to Forgejo | OK |
| `mass_assignment/NOT_VERIFIABLE/FIELDS_NOT_EXPOSED` | crapi-kong: the lab as built: the crAPI order read back shows none of the injected field names (its owner is `user`) | OK |
| `mass_assignment/NOT_VERIFIABLE/FIELDS_NOT_INJECTED` | forgejo-kong: the repository resource's create body is the JSON string "not-an-object", so no field can be merged into it | OK |
| `mass_assignment/NOT_VERIFIABLE/OBJECT_NOT_READABLE` | forgejo-kong: a route answers the repository's read 404 to everyone | OK |
| `mass_assignment/NOT_VERIFIABLE/OBJECT_NOT_CREATED` | forgejo-kong: the repository resource's create body is given a name Forgejo refuses (spaces): the plain create fails too, so the injected create's refusal is OBJECT_NOT_CREATED | OK |
| `*/NOT_VERIFIABLE/UPSTREAM_UNAVAILABLE` | forgejo-kong: a route answers the repository's read 503 to everyone: both read-backs unavailable | OK |
| `*/NOT_VERIFIABLE/RATE_LIMITED` | forgejo-kong: a route answers the repository's read 429 to everyone: both read-backs throttled | OK |
| `*/NOT_VERIFIABLE/SERVER_ERROR` | forgejo-kong: a route answers the repository's read 500 to everyone: both read-backs fail | OK |
| `*/NOT_VERIFIABLE/NO_RESPONSE` | forgejo-kong: a route makes the repository's read sleep 7 s, past the run's 5 s read timeout | OK |

<!-- [[[end]]] -->

### 4.2 Results on the labs

<!-- [[[cog import generate_docs as g; cog.out(g.lab_results("2.5", page=cog.inFile)) ]]] -->

Each lab as built, reset, every test run (the first of the runs): E2, [complete run](../../../experiments/README.md), campaign at commit `200ba46`. After each finding, where its fix goes: the service, the gateway, the service or the gateway, or the specification; set aside when it depends on where the tool runs from (not counted).

| Lab | Status | Findings (where each comes from), or why |
|---|---|---|
| forgejo-kong | PASS | 2 enforced. |
| crapi-kong | PASS (partial) | 1 enforced, 1 not verifiable. |
| forgejo-apisix | PASS | 2 enforced. |

<!-- [[[end]]] -->

## 5. Limitations

- Sensitive fields are judged by name: an oddly-named sensitive field is missed. A finding rests on one stated
  assumption, that a field so named holds what its name says (a content `hash` does not), hence FIRM, not CERTAIN.
- Mass assignment shows that a field is bound, not that ownership moved: the injected value is a string sentinel, not
  another user's identifier, and only the top level of the create body is extended, with the fields it does not set
  already. `NO_MASS_ASSIGNMENT` rests on the injected fields the read-back shows: one not shown may be bound unseen,
  and one shown with an object value (Forgejo's `owner`) is taken as not bound, which a binder that silently
  converts the string would contradict. A field shown with a number or a boolean is not counted as shown (a string
  silently converted to a number cannot be told from a field not bound).
- A served read whose body is not a JSON object or array (HTML, XML, plain text) shows no field to scan: it is
  `NOT_VERIFIABLE/OBJECT_NOT_JSON`, not `NO_SENSITIVE_FIELD`.
- The scan descends three levels into the response and reads the first five items of each list; a deeper sensitive
  field, or one only in a later list item, is missed.
- The object comes from `owned_object_resources`: deriving a candidate object from the target finds none on the
  three labs, because establishing ownership cannot be made target-agnostic (the measurement and what it means are
  in [test 2.2's limitations](2-2-object-level-authorization.md#5-limitations)). Without a configured resource this
  test gives no verdict.

Other ways the guarantee can be violated, not verified here:

- **Sensitive field outside the configured object.** A password hash exposed only by the user's profile
  (`/users/me`) or a user listing: only the configured object is read, and a profile is not a creatable object (on
  the labs the objects are a crAPI order and a Forgejo repository).
- **Another user's view.** A field the owner may see but another user may not (the owner's email or location on a
  shared or public object, OWASP API3:2023 scenario 1, crAPI's community posts) is returned to that user: only the
  owner reads the object, no other user's read is compared with it.
- **Role-based filtering missing.** A field only an administrator may see (an internal note, a risk score) is
  returned to an ordinary user: no administrator read is compared with the user's, and an admin-only field that is
  not secret by its name cannot be recognised generically.
- **Nested object over-exposure.** An order embeds its `user` object whole, with email and phone: nested objects
  are scanned, but personal data are not sensitive names, so only a nested secret is caught.
- **Privileged field outside the probe.** A boolean-only privileged field (`is_admin: true`), or a field name
  outside the probe's set, is bound: a boolean reflected in the response cannot be told from a legitimately true
  one, so only string sentinels under a fixed set of names are sent.
- **Mass assignment on an update.** A `PATCH` or `PUT` that binds a privileged field: only the create body is
  extended.

## 6. Sources

- OWASP API3:2023 Broken Object Property Level Authorization: https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/
- OWASP ASVS v5.0.0-15.3.1 (only the required fields), v5.0.0-15.3.3 (mass assignment): https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md
- OWASP ASVS v5.0.0-8.2.3 (field-level access, BOPLA): https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md
- CWE-213 Exposure of Sensitive Information Due to Incompatible Policies: https://cwe.mitre.org/data/definitions/213.html
- CWE-915 Improperly Controlled Modification of Dynamically-Determined Object Attributes (mass assignment): https://cwe.mitre.org/data/definitions/915.html

## 7. Inputs

A disposable object owned by user_a, created through a configured `resources:` resource (`owned_object_resources`,
the same as test 2.2). For mass assignment the create body is extended with a string sentinel unlikely to appear by chance
(`src/tests/helpers/resources.py`, `extra_body`).

## 8. Outcomes

SKIP without user_a or `owned_object_resources`. Otherwise FAIL on a sensitive field or a mass assignment, PASS when
neither is found.

## 9. Findings

<!-- [[[cog import generate_docs as g; cog.out(g.finding_titles("2.5")) ]]] -->

- "Response carries sensitive field(s): <fields>"
- "Object bound client-controlled field(s): <fields>"

<!-- [[[end]]] -->

`evidence_ref` the read-back; the titles name the fields.

## 10. Effects on the target

`CHANGES_DATA`: creates two disposable objects owned by user_a (one plain, one with injected fields) and deletes
both; an object that cannot be deleted (a crAPI order) stays and is named in a note of the result.

## 11. Per gateway

Independent of the adapter: property filtering and body binding are the application's.

## 12. Configuration

<!-- [[[cog import generate_docs as g; cog.out(g.test_params("2.5", page=cog.inFile)) ]]] -->

Section [`tests.domain_2.test_2_5`](../../03-reference/01-configuration.md#testsdomain_2test_2_5) of `config.yaml`:

| Key | Type | Default | Description |
|---|---|---|---|
| `owned_object_resources` | list | empty, **needed to run** | The config.yaml `resources:` resources that each create a disposable object owned by user_a (the same as test 2.2); each is checked in turn. Without any the test cannot run. |

<!-- [[[end]]] -->

## 13. Remediation

Filter responses server-side to the fields the consumer may see (ASVS v5.0.0-15.3.1); bind only an allowlist of
request fields, never the whole body (mass assignment, CWE-915).
