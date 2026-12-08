# ext.1.5.testssl TLS Stack Analysis

> **Audience:** analysts, contributors · **Source of truth:**
> [`src/external_tests/ext_test_1_5_tls_analysis.py`](../../../../src/external_tests/ext_test_1_5_tls_analysis.py), [`src/connectors/testssl.py`](../../../../src/connectors/testssl.py)

<!-- [[[cog import generate_docs as g; cog.out(g.test_header("ext.1.5.testssl", page=cog.inFile)) ]]] -->

|  |  |
|---|---|
| Test ID | `ext.1.5.testssl` |
| Name | TLS Stack Analysis (testssl.sh) |
| Domain | 1 - Identity and Authentication |
| Priority / strategy | P2 / BLACK_BOX |
| Effect | STRESSES_TARGET |
| CWE | CWE-326 |
| Standards | `OWASP API8:2023`, `NIST SP 800-52r2`, `OWASP ASVS v5.0.0-12.1.1`, `OWASP ASVS v5.0.0-12.1.2`, `OWASP ASVS v5.0.0-12.2.2`, `RFC 8996` |
| Tags | `transport-security`, `tls`, `cipher-suite`, `protocol-version` |
| Prerequisites | none |
| Needs | - |
| Parameters | none |
| Tool | `testssl` ([`external_tools.testssl`](../../../03-reference/01-configuration.md#external_tools)) |

<!-- [[[end]]] -->

**Tool:** testssl.sh (pinned by `install_tools.sh`). **Same guarantee:** test
[`1.5`](../../domain-1/1-5-credentials-over-an-insecure-channel.md) covers the HTTP layer (a plain-HTTP request
forced onto HTTPS, the HSTS header); this test scans the TLS handshake.

## 1. Guarantee

The TLS handshake that carries the credential is sound: only TLS 1.2/1.3 are offered, only recommended cipher suites
(authenticated encryption; forward secrecy, which ASVS v5.0.0-12.1.2 requires only at Level 3), the certificate chain is valid and trusted, and no known TLS vulnerability is
present. testssl.sh performs the scan; we point it at the gateway's HTTPS listener and judge its findings. We do not
reimplement the handshake (rule 11).

A PASS promises that testssl.sh found no SSLv2, SSLv3, TLS 1.0 or TLS 1.1 offered and reported no HIGH or CRITICAL
weakness on the target. It promises nothing about the
HTTP redirect or HSTS (test `1.5`). OWASP API8:2023 (the hardening of the API stack, whose list names TLS); NIST SP 800-52 Rev.2; ASVS v5.0.0-12.1.1 (only the latest TLS
versions enabled).

**How it is violated.**

- **Deprecated protocol supported.** The server accepts SSLv2, SSLv3, TLS 1.0 or TLS 1.1: an attacker forces a
  downgrade and decrypts traffic using known weaknesses (BEAST, POODLE).
- **Weak TLS configuration.** The server offers broken ciphers (NULL, export, RC4, DES), is exposed to a known TLS
  vulnerability, or presents a certificate that is expired, untrusted or for another host: an attacker decrypts the
  traffic or impersonates the API.

## 2. Test

### 2.1 Sub-tests

| Sub-test | What it verifies |
|---|---|
| `tls_configuration` | **Deprecated protocol supported** (SSLv2, SSLv3, TLS 1.0 or TLS 1.1 offered, CERTAIN) and **Weak TLS configuration**, as far as testssl.sh rates a finding HIGH or CRITICAL (FIRM): NULL, anonymous, export ciphers (CRITICAL) and RC4/DES-class ciphers (HIGH), a known TLS vulnerability, a failed chain of trust or an expired certificate (CRITICAL), a certificate expiring within 30 days or not matching the host (HIGH) |

### 2.2 Preconditions and reference responses

testssl.sh must be installed and the base URL must be `https` (else SKIP). No reference responses: testssl connects to the target itself and its
findings are the evidence. A note states when certificate trust rests on the configured `ca_bundle`.

### 2.3 Probes

One testssl.sh scan of `host:port`, run as a subprocess through the connector, with `--warnings batch` and no
terminal input, so that it never waits for a keypress. The reproducible command is shown in the report for manual verification;
its findings are read from the JSON output. Its exit code is the number of errors or ambiguous results it met
(testssl.sh's manual, "EXIT STATUS"): the scan completed and its findings are judged, the count goes in a note;
an exit code above 200 is an error (242 and above are its own failures: connectivity, DNS, OpenSSL).

## 3. Oracle

<!-- [[[cog import generate_docs as g; cog.out(g.oracle_table("ext.1.5.testssl")) ]]] -->

| Case | Outcome / detail | Confidence |
|---|---|---|
| testssl.sh finds SSLv2, SSLv3, TLS 1.0 or TLS 1.1 offered (a handshake succeeded) | `VIOLATION/DEPRECATED_PROTOCOL` | CERTAIN |
| testssl.sh rates a finding HIGH or CRITICAL (not about revocation, and not a valid certificate that expires soon) | `VIOLATION/TLS_WEAKNESS` | FIRM |
| a HIGH or CRITICAL finding about revocation (no OCSP or CRL) | `NOT_VERIFIABLE/CERT_REVOCATION_NOT_CHECKABLE` | - |
| no weakness, and a FATAL entry says the scan did not finish | `NOT_VERIFIABLE/SCAN_INCOMPLETE` | - |
| no weakness and no deprecated protocol in a finished scan | `ENFORCED/NO_TLS_WEAKNESS` | - |

<!-- [[[end]]] -->

## 4. Validation

### 4.1 Oracle cases

<!-- [[[cog import generate_docs as g; cog.out(g.oracle_validation("ext.1.5.testssl", page=cog.inFile)) ]]] -->

Every case of the oracle, produced on a lab and judged by the code: E1, [oracle validation](../../../../experiments/README.md), campaign at commit `200ba46`. 4 of 4 produced cases gave the declared outcome; 1 no lab can produce.

| Case | Lab, how it is produced | Result |
|---|---|---|
| `tls_configuration/VIOLATION/DEPRECATED_PROTOCOL/CERTAIN` | forgejo-kong: Kong recreated with KONG_SSL_PROTOCOLS=TLSv1 TLSv1.1 TLSv1.2 TLSv1.3 and KONG_SSL_CIPHER_SUITE=old: testssl.sh finds TLS1 and TLS1_1 offered | OK |
| `tls_configuration/VIOLATION/TLS_WEAKNESS/FIRM` | forgejo-kong: target.tls set to verify: false with no ca_bundle, so testssl.sh runs without --add-ca and rates the private chain cert_chain_of_trust CRITICAL | OK |
| `tls_configuration/NOT_VERIFIABLE/CERT_REVOCATION_NOT_CHECKABLE` | forgejo-kong: the lab as built: the labs' private CA offers no OCSP or CRL, which testssl.sh rates HIGH | OK |
| `tls_configuration/NOT_VERIFIABLE/SCAN_INCOMPLETE` | not producible (environment): In testssl.sh 3.x a FATAL entry without exiting comes only from ip_fatal (a host name that resolves to several addresses, one of which refuses the connection); every other FATAL exits with 242 or above, which the connector turns into ERROR. The labs' base URL is localhost, which resolves to 127.0.0.1 only, and any other name fails the certificate's names (localhost, 127.0.0.1, kong, apisix), which testssl.sh rates as a weakness | - |
| `tls_configuration/ENFORCED/NO_TLS_WEAKNESS` | forgejo-kong: the lab as built: only TLS 1.2/1.3 with ECDHE + AES-GCM, no HIGH or CRITICAL finding other than revocation | OK |

<!-- [[[end]]] -->

### 4.2 Results on the labs

<!-- [[[cog import generate_docs as g; cog.out(g.lab_results("ext.1.5.testssl", page=cog.inFile)) ]]] -->

Each lab as built, reset, every test run (the first of the runs): E2, [complete run](../../../../experiments/README.md), campaign at commit `200ba46`. After each finding, where its fix goes: the service, the gateway, the service or the gateway, or the specification; set aside when it depends on where the tool runs from (not counted).

| Lab | Status | Findings (where each comes from), or why |
|---|---|---|
| forgejo-kong | PASS (partial) | 1 enforced, 1 not verifiable. |
| crapi-kong | PASS (partial) | 1 enforced, 1 not verifiable. |
| forgejo-apisix | PASS (partial) | 1 enforced, 1 not verifiable. |

<!-- [[[end]]] -->

## 5. Limitations

- The oracle rests on testssl.sh's severity class; an installed version other than `expected_version` is warned
  about (the oracle was written against that version's output).
- testssl.sh's summary of the HTTP security headers (`security_headers`) is not shown: those headers are test
  `6.2`'s question (rule 10).
- Besides an offered deprecated protocol, only what testssl.sh rates HIGH or CRITICAL fails. With the pinned
  version (3.2.3), obsoleted CBC suites are rated LOW (not shown) and 3DES MEDIUM (a note).

Other ways the guarantee can be violated, not verified here:

- **No forward secrecy.** Static RSA key exchange is offered, or no ECDHE suite, so recorded traffic is decrypted
  once the server's private key leaks: testssl.sh 3.2.3 rates an offered static-RSA AEAD suite OK and a server with
  no forward-secret suite at all MEDIUM (a note), below the severities judged.
- **Certificate not publicly logged.** The certificate carries no Signed Certificate Timestamps (RFC 6962), so a
  misissued certificate for the host is not detectable: testssl.sh reports Certificate Transparency at INFO, not
  judged.
- **Certificate not revocable.** The certificate offers no OCSP or CRL, so a compromised certificate cannot be
  revoked: reported `NOT_VERIFIABLE/CERT_REVOCATION_NOT_CHECKABLE`, not failed, since it is the normal state of an
  internal private-CA gateway (on a public-CA certificate, enable OCSP).
- **Latest protocol or strongest suite not preferred.** TLS 1.3 not offered, or no server cipher order
  (ASVS v5.0.0-12.1.1, 12.1.2): testssl.sh rates them below HIGH, so they are not failed.
- **Certificate not publicly trusted.** With `target.tls.ca_bundle` set, a certificate trusted only through that
  authority passes (a note says so): ASVS v5.0.0-12.2.2, publicly trusted certificates on external facing services,
  is then not verified.
- **Credential over plain HTTP, or HSTS missing.** No TLS at all, plain HTTP accepted or redirected, HSTS missing
  or weak: the HTTP layer, judged by test `1.5`.

## 6. Sources

- OWASP API8:2023 Security Misconfiguration, whose list of weaknesses names "Transport Layer Security (TLS) is
  missing" and "appropriate security hardening is missing across any part of the API stack". API2:2023 is not
  cited: this test carries no credential and judges a TLS stack, and API2's own list says nothing
  about the handshake: https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/
- NIST SP 800-52 Rev.2 (TLS configuration): https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-52r2.pdf
- OWASP ASVS v5.0.0-12.1.1 (only the latest TLS versions enabled, e.g. TLS 1.2/1.3): https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md
- OWASP ASVS v5.0.0-12.1.2 (only recommended cipher suites, the strongest preferred): https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md
- OWASP ASVS v5.0.0-12.2.2 (publicly trusted TLS certificates on external facing services): https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x21-V12-Secure-Communication.md
- RFC 8996 (Deprecating TLS 1.0 and TLS 1.1): https://www.rfc-editor.org/rfc/rfc8996.html
- CWE-326 Inadequate Encryption Strength: https://cwe.mitre.org/data/definitions/326.html
- testssl.sh: https://testssl.sh/

## 7. Inputs

The HTTPS base URL (`target.endpoint_base_url()`), the tool's timeout and flags
(`external_tools.testssl.timeout_seconds`, `extra_flags`), and `target.tls.ca_bundle` (passed to testssl as
`--add-ca` so the configured authority is trusted too). No credential.

## 8. Outcomes

SKIP when testssl.sh is not installed or the base URL is not `https`. Otherwise FAIL on an offered deprecated
protocol or any HIGH/CRITICAL weakness; NOT_VERIFIABLE (`SCAN_INCOMPLETE`) when a FATAL entry says the scan did not
finish and no weakness was found; PASS when there is none (a **partial** PASS when the certificate's revocation
could not be checked, which is NOT_VERIFIABLE with a note).

## 9. Findings

<!-- [[[cog import generate_docs as g; cog.out(g.finding_titles("ext.1.5.testssl")) ]]] -->

- "TLS weakness (<lower>): <identifier>"
- "Deprecated TLS protocol offered: <identifier>"

<!-- [[[end]]] -->

`evidence_ref` testssl.sh's output artifact.

## 10. Effects on the target

`STRESSES_TARGET`: a TLS scan is hundreds of handshakes, malformed-handshake probes (Heartbleed, ROBOT) and up to ten
client renegotiations; no credential, no change to the data. It runs with the other stress tests, after the read-only
and data-changing ones (rule 7), since a connection limit or a ban it trips would spoil the tests that follow.

## 11. Per gateway

Independent of the adapter: testssl scans the HTTPS listener directly. The scan reaches whatever TLS endpoint
`base_url` names.

## 12. Configuration

No test parameter. The tool is configured under `external_tools.testssl` (`timeout_seconds`, `extra_flags`,
`expected_version`, `dev_mode`). testssl.sh is the single TLS analysis tool for this guarantee.

## 13. Remediation

Disable every deprecated protocol (SSLv3, TLS 1.0/1.1) and weak cipher (RC4, 3DES, static RSA key exchange) in the
gateway's TLS configuration, keep only TLS 1.2/1.3 with ECDHE + AES-GCM, and serve a certificate from a CA the
clients trust (NIST SP 800-52 Rev.2, ASVS v5.0.0-12.1.1).
