# tls-lint

Offline linter for X.509 certificates, certificate chains and nginx/Apache TLS configs. The DER/ASN.1 parser and the X.509 decoder are written from scratch in the standard library. It reads the files you give it and never opens a network connection: no scanning, no handshakes, no OCSP or CRL fetches, not even to localhost.

```
pip install .            # stdlib only
pip install ".[ecdsa]"   # optional: cryptography, used only to verify ECDSA and Ed25519 signatures
```

## Usage

```
tls-lint cert leaf.pem other.der          # lint each certificate on its own
tls-lint chain bundle.pem                 # lint a bundle as a served chain (plus each cert)
tls-lint chain bundle.pem --trust root.pem
tls-lint config /etc/nginx/nginx.conf     # nginx or Apache, detected from the content
tls-lint config site.conf --type apache
tls-lint lints                            # list every lint with its source
```

Common flags: `-f text|json|sarif|html`, `-o FILE`, `--fail-on info|warning|error|never` (default `error`; exit code 1 when a finding at or above it exists, 2 when nothing could be parsed), `--disable TL010,TL069`, `--expiry-days N` (default 30) and `--now 2026-12-01T12:00:00` to evaluate expiry at a fixed time.

Try it on the bundled examples (public certs from a throwaway test CA minted 2026-12-01; their keys were never written to disk):

```
cd examples
tls-lint chain certs/broken-bundle.pem --now 2026-12-01T12:00:00
tls-lint config nginx-legacy.conf
tls-lint chain certs/broken-bundle.pem -f html -o report.html
```

`examples/report.html` is a sample of the HTML report: a frosted-glass page with a chain diagram (inline SVG), the findings table with each lint's source, and decoded certificate details. SARIF output loads into GitHub code scanning.

## How it works

```mermaid
flowchart LR
  A[PEM / DER files] --> B[asn1.py<br/>bounds-checked TLV reader]
  B --> C[x509.py<br/>TBSCertificate, names, SPKI, extensions]
  C --> D[certlints.py<br/>BR profile + expiry]
  C --> E[chain.py<br/>order, AKI/SKI, DN, path length]
  E --> F[verify.py<br/>RSA PKCS#1 v1.5 by hand<br/>ECDSA/Ed25519 via optional cryptography]
  G[nginx / Apache conf] --> H[config.py<br/>tokenizer + Mozilla cipher rules]
  D --> R[report.py<br/>text / JSON / SARIF / HTML]
  E --> R
  H --> R
```

- **Parser.** `asn1.py` reads tag-length-value with definite lengths only (indefinite, over-long and overrunning lengths are rejected), and decodes INTEGER, BOOLEAN, BIT STRING, OCTET STRING, OIDs, UTCTime/GeneralizedTime and the DER string types. `x509.py` decodes the TBSCertificate, subject/issuer DNs, validity, the public key (RSA modulus and exponent, EC named curve, Ed25519/Ed448), the signature algorithm, and these extensions: basicConstraints, keyUsage, extKeyUsage, subjectAltName (DNS, IP, email, URI, directoryName), SKI, AKI, CRL distribution points, AIA, certificatePolicies, nameConstraints and the embedded SCT list (count only). Every failure raises `ParseError` (`ASN1Error` or `CertificateError`).
- **Signatures.** RSA PKCS#1 v1.5 is verified with `pow()` and a strict DigestInfo parse (hash OID must match the signature algorithm, NULL parameters, no trailing bytes, constant-time digest compare). ECDSA and Ed25519 are delegated to the `cryptography` package when it is installed; without it those signatures are reported as TL047 (not checked) rather than passed. RSASSA-PSS is also reported as not checked.
- **Chains.** Issuers are found by subject DN, falling back to AKI = SKI. A CA at the top of the bundle whose issuer is absent is treated as anchored by the client's trust store, unless a root is present in the bundle or `--trust`, in which case the gap is reported.
- **Configs.** nginx is tokenized (quotes, comments, blocks) and `http`-level `ssl_*` directives are inherited by each TLS `server`. Apache `<VirtualHost>` sections inherit global directives, and `SSLProtocol` set arithmetic (`all -SSLv3`, `-all +TLSv1.2`) is evaluated. Cipher checks follow Mozilla's intermediate and modern profiles.

## Lints

50 lints. Every finding in every output format carries the lint id, severity, explanation and source. BR section numbers follow the 2.x (2023+) numbering.

| ID | Name | Severity | What it checks | Source |
|---|---|---|---|---|
| TL001 | `validity-too-long` | error | Subscriber certificates issued after 2020-09-01 must not be valid for more than 398 days. | CA/B Forum TLS Baseline Requirements v2.x §6.3.2 |
| TL002 | `san-missing` | error | TLS clients match hostnames only against subjectAltName; a leaf without DNS or IP SANs matches nothing. | CA/B Forum TLS Baseline Requirements v2.x §7.1.2.7.12; RFC 9525 §6 |
| TL003 | `cn-not-in-san` | warning | If a commonName is present it must repeat one of the subjectAltName values. | CA/B Forum TLS Baseline Requirements v2.x §7.1.4 (commonName) |
| TL004 | `wildcard-misuse` | error | A wildcard must be the whole left-most label, appear once, and cover at least a registrable domain. | CA/B Forum TLS Baseline Requirements v2.x §7.1.2.7.12 (Wildcard Domain Name); RFC 9525 §6.3 |
| TL005 | `ip-in-cn` | warning | IP addresses belong in an iPAddress SAN. Clients do not read the CN, and many reject IPs there. | RFC 9525 §6 (CN-IDs are not used); CA/B Forum TLS Baseline Requirements v2.x §7.1.4 |
| TL006 | `rsa-key-too-small` | error | RSA keys must have a modulus of at least 2048 bits. | CA/B Forum TLS Baseline Requirements v2.x §6.1.5 |
| TL007 | `weak-ec-curve` | error | Only NIST P-256, P-384 and P-521 are allowed for ECDSA subscriber and CA keys. | CA/B Forum TLS Baseline Requirements v2.x §6.1.5 |
| TL008 | `weak-signature-hash` | error | SHA-1, MD5 and MD2 signatures are forgeable or deprecated; use SHA-256 or stronger. | CA/B Forum TLS Baseline Requirements v2.x §7.1.3.2; RFC 6194 |
| TL009 | `serial-not-positive` | error | The serial number must be a positive integer. | RFC 5280 §4.1.2.2; CA/B Forum TLS Baseline Requirements v2.x §7.1 |
| TL010 | `serial-low-entropy` | warning | Serials must hold at least 64 bits of CSPRNG output. Heuristic: a serial shorter than 64 bits cannot. | CA/B Forum TLS Baseline Requirements v2.x §7.1 |
| TL011 | `serial-too-long` | error | Conforming CAs must not use serial numbers longer than 20 octets. | RFC 5280 §4.1.2.2 |
| TL012 | `leaf-is-ca` | error | A server certificate must have basicConstraints cA=FALSE, or it can issue certificates for any name. | CA/B Forum TLS Baseline Requirements v2.x §7.1.2.7.8; RFC 5280 §4.2.1.9 |
| TL013 | `keyusage-key-mismatch` | error | keyUsage bits must be ones the key type can perform (no keyEncipherment for EC or Ed25519, no keyAgreement for RSA). | RFC 3279 §2.3.1; RFC 5480 §3; RFC 8410 §5 |
| TL014 | `eku-missing-serverauth` | error | A TLS server certificate must carry extKeyUsage with id-kp-serverAuth. | CA/B Forum TLS Baseline Requirements v2.x §7.1.2.7.10 |
| TL015 | `leaf-missing-digitalsignature` | warning | ECDHE key exchange signs with the certificate key, so a leaf keyUsage needs digitalSignature. | CA/B Forum TLS Baseline Requirements v2.x §7.1.2.7.11; RFC 5246 §7.4.2 |
| TL016 | `not-v3` | error | Certificates must be X.509 version 3; v1 and v2 cannot carry extensions. | RFC 5280 §4.1.2.1; CA/B Forum TLS Baseline Requirements v2.x §7.1.1 |
| TL017 | `ca-missing-keycertsign` | error | A CA certificate must assert keyCertSign in keyUsage. | RFC 5280 §4.2.1.3; CA/B Forum TLS Baseline Requirements v2.x §7.1.2.10.7 |
| TL018 | `ca-basicconstraints-not-critical` | warning | Conforming CAs must mark basicConstraints critical in CA certificates. | RFC 5280 §4.2.1.9 |
| TL019 | `ca-missing-ski` | warning | CA certificates must include subjectKeyIdentifier so path builders can find them. | RFC 5280 §4.2.1.2 |
| TL020 | `missing-aki` | warning | Every certificate except a self-signed root must include authorityKeyIdentifier. | RFC 5280 §4.2.1.1 |
| TL021 | `leaf-missing-aia` | warning | Subscriber certificates must carry authorityInformationAccess with a caIssuers URL so clients can fetch a missing intermediate. | CA/B Forum TLS Baseline Requirements v2.x §7.1.2.7.7 |
| TL022 | `any-eku-in-leaf` | warning | anyExtendedKeyUsage must not appear in subscriber certificates. | CA/B Forum TLS Baseline Requirements v2.x §7.1.2.7.10 |
| TL023 | `invalid-dns-name` | error | dNSName SANs must use preferred name syntax: LDH labels of 1 to 63 characters, no underscores or trailing dots. | CA/B Forum TLS Baseline Requirements v2.x §7.1.2.7.12; RFC 5280 §4.2.1.6; RFC 1034 §3.5 |
| TL024 | `internal-name` | warning | Publicly trusted certificates must not contain internal names, reserved TLDs, or private or reserved IP addresses. | CA/B Forum TLS Baseline Requirements v2.x §4.2.2 and §7.1.2.7.12 |
| TL025 | `rsa-weak-exponent` | warning | The RSA public exponent must be odd and at least 3, and should be at least 65537. | CA/B Forum TLS Baseline Requirements v2.x §6.1.6 |
| TL030 | `expired` | error | The certificate's notAfter is in the past; clients will reject it. | RFC 5280 §4.1.2.5 |
| TL031 | `not-yet-valid` | error | The certificate's notBefore is in the future; clients will reject it until then. | RFC 5280 §4.1.2.5 |
| TL032 | `expires-soon` | warning | The certificate expires within the configured window; renew it before clients start failing. | Operational (configurable with --expiry-days) |
| TL040 | `chain-order` | warning | The server must send the leaf first, then each certificate directly certifying the one before it. | RFC 8446 §4.4.2; RFC 5246 §7.4.2 |
| TL041 | `aki-ski-mismatch` | error | The authorityKeyIdentifier of a certificate should equal the subjectKeyIdentifier of its issuer. | RFC 5280 §4.2.1.1 and §4.2.1.2 |
| TL042 | `issuer-dn-mismatch` | error | A certificate's issuer name must equal the subject name of the certificate that signed it. | RFC 5280 §6.1.3 (a)(4) |
| TL043 | `missing-intermediate` | error | A certificate's issuer is neither in the bundle nor self-signed, so clients without a cached intermediate cannot build a path. | RFC 8446 §4.4.2; CA/B Forum BR §7.1.2.7.7 |
| TL044 | `self-signed-leaf` | warning | The first certificate is self-signed and not a CA; browsers will not trust it without a manual exception. | RFC 5280 §6.1 |
| TL045 | `path-length-violation` | error | A CA certificate's pathLenConstraint allows fewer intermediates below it than the chain contains. | RFC 5280 §4.2.1.9 and §6.1.4 (l) |
| TL046 | `bad-signature` | error | The certificate's signature does not verify with its issuer's public key. | RFC 5280 §6.1.3 (a)(1); RFC 8017 §8.2.2 |
| TL047 | `signature-not-checked` | info | The signature algorithm is not verified by this tool (RSASSA-PSS, or ECDSA/Ed25519 without the optional cryptography backend). | Tool limitation |
| TL048 | `root-in-bundle` | info | A self-signed root is included; clients already hold trust anchors, so sending it only adds bytes. | RFC 8446 §4.4.2 |
| TL049 | `issuer-not-ca` | error | A certificate in the issuer position does not assert basicConstraints CA:TRUE. | RFC 5280 §6.1.4 (k) |
| TL060 | `legacy-tls-version` | error | TLS 1.0 and 1.1 are deprecated; Mozilla intermediate allows only TLS 1.2 and 1.3. | RFC 8996; Mozilla Server Side TLS guidelines v5.7 (wiki.mozilla.org/Security/Server_Side_TLS) |
| TL061 | `ssl-protocol-enabled` | error | SSLv2 and SSLv3 are broken (DROWN, POODLE) and must never be enabled. | RFC 7568; RFC 6176 |
| TL062 | `weak-cipher` | error | RC4, 3DES, single DES, NULL, EXPORT, anonymous and MD5 suites are excluded by every Mozilla profile. | Mozilla Server Side TLS guidelines v5.7 (wiki.mozilla.org/Security/Server_Side_TLS); RFC 7465; RFC 7525 §4.1 |
| TL063 | `cbc-cipher` | warning | CBC-mode suites are absent from Mozilla intermediate and modern; prefer AES-GCM and ChaCha20-Poly1305. | Mozilla Server Side TLS guidelines v5.7 (wiki.mozilla.org/Security/Server_Side_TLS) |
| TL064 | `no-aead-cipher` | error | The TLS 1.2 cipher list contains no AEAD suite, so every TLS 1.2 connection uses CBC or worse. | Mozilla Server Side TLS guidelines v5.7 (wiki.mozilla.org/Security/Server_Side_TLS); RFC 9325 §4.2 |
| TL065 | `no-forward-secrecy` | warning | Static-RSA key exchange suites lack forward secrecy; Mozilla intermediate uses only ECDHE and DHE. | Mozilla Server Side TLS guidelines v5.7 (wiki.mozilla.org/Security/Server_Side_TLS); RFC 9325 §4.1 |
| TL066 | `hsts-missing` | warning | No Strict-Transport-Security header is set, so the first request can be downgraded to HTTP. | RFC 6797; Mozilla Server Side TLS guidelines v5.7 (wiki.mozilla.org/Security/Server_Side_TLS) |
| TL067 | `hsts-short-max-age` | warning | HSTS max-age under one year (31536000) gives weak protection; Mozilla recommends two years. | RFC 6797 §6.1.1; hstspreload.org requirements |
| TL068 | `cert-chain-missing` | error | No certificate file is configured, or the referenced file holds only the leaf without intermediates. | RFC 8446 §4.4.2; nginx ssl_certificate docs; Apache SSLCertificateFile docs |
| TL069 | `ocsp-stapling-off` | info | OCSP stapling is not enabled. Mozilla configs enable it; it only matters if your CA still runs OCSP. | RFC 6066 §8; Mozilla Server Side TLS guidelines v5.7 (wiki.mozilla.org/Security/Server_Side_TLS) |
| TL070 | `tls13-disabled` | warning | The protocol list is set but omits TLS 1.3, which both Mozilla intermediate and modern enable. | RFC 8446; Mozilla Server Side TLS guidelines v5.7 (wiki.mozilla.org/Security/Server_Side_TLS) |
| TL071 | `tls-compression` | error | TLS-level compression leaks secrets through the CRIME attack. | RFC 7457 §2.6 (CRIME) |

## Evaluation (synthetic)

`eval/gen.py` mints a private test CA with `cryptography` and produces labelled inputs: 45 certificate cases (clean leaves for RSA, P-256, P-384 and Ed25519, clean CAs, boundary cases such as a 397-day validity and a 64-bit serial, and one or more cases per defect), 13 chain cases and 33 nginx/Apache configs. `eval/run_eval.py` generates 5 samples of every certificate and chain case, lints them, and scores each lint against its labels. Run it with:

```
python eval/run_eval.py --n 5 --fuzz 500
```

**These numbers are synthetic.** The generator and the lints were written together, so 1.00 means "fires on the defect it was built for and stays quiet on the clean and boundary cases", not "accurate on real-world certificates". The two TL063 misses are deliberate: `HIGH:!aNULL:!MD5` expands to CBC suites inside OpenSSL, and a token-level linter cannot see that.

| Lint | Name | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|---|
| TL001 | validity-too-long | 5 | 0 | 0 | 1.00 | 1.00 |
| TL002 | san-missing | 10 | 0 | 0 | 1.00 | 1.00 |
| TL003 | cn-not-in-san | 10 | 0 | 0 | 1.00 | 1.00 |
| TL004 | wildcard-misuse | 10 | 0 | 0 | 1.00 | 1.00 |
| TL005 | ip-in-cn | 5 | 0 | 0 | 1.00 | 1.00 |
| TL006 | rsa-key-too-small | 5 | 0 | 0 | 1.00 | 1.00 |
| TL007 | weak-ec-curve | 5 | 0 | 0 | 1.00 | 1.00 |
| TL008 | weak-signature-hash | 5 | 0 | 0 | 1.00 | 1.00 |
| TL009 | serial-not-positive | 10 | 0 | 0 | 1.00 | 1.00 |
| TL010 | serial-low-entropy | 5 | 0 | 0 | 1.00 | 1.00 |
| TL011 | serial-too-long | 5 | 0 | 0 | 1.00 | 1.00 |
| TL012 | leaf-is-ca | 5 | 0 | 0 | 1.00 | 1.00 |
| TL013 | keyusage-key-mismatch | 10 | 0 | 0 | 1.00 | 1.00 |
| TL014 | eku-missing-serverauth | 15 | 0 | 0 | 1.00 | 1.00 |
| TL015 | leaf-missing-digitalsignature | 5 | 0 | 0 | 1.00 | 1.00 |
| TL016 | not-v3 | 5 | 0 | 0 | 1.00 | 1.00 |
| TL017 | ca-missing-keycertsign | 5 | 0 | 0 | 1.00 | 1.00 |
| TL018 | ca-basicconstraints-not-critical | 5 | 0 | 0 | 1.00 | 1.00 |
| TL019 | ca-missing-ski | 5 | 0 | 0 | 1.00 | 1.00 |
| TL020 | missing-aki | 10 | 0 | 0 | 1.00 | 1.00 |
| TL021 | leaf-missing-aia | 10 | 0 | 0 | 1.00 | 1.00 |
| TL022 | any-eku-in-leaf | 5 | 0 | 0 | 1.00 | 1.00 |
| TL023 | invalid-dns-name | 10 | 0 | 0 | 1.00 | 1.00 |
| TL024 | internal-name | 15 | 0 | 0 | 1.00 | 1.00 |
| TL025 | rsa-weak-exponent | 5 | 0 | 0 | 1.00 | 1.00 |
| TL030 | expired | 5 | 0 | 0 | 1.00 | 1.00 |
| TL031 | not-yet-valid | 5 | 0 | 0 | 1.00 | 1.00 |
| TL032 | expires-soon | 5 | 0 | 0 | 1.00 | 1.00 |
| TL040 | chain-order | 5 | 0 | 0 | 1.00 | 1.00 |
| TL041 | aki-ski-mismatch | 5 | 0 | 0 | 1.00 | 1.00 |
| TL042 | issuer-dn-mismatch | 5 | 0 | 0 | 1.00 | 1.00 |
| TL043 | missing-intermediate | 10 | 0 | 0 | 1.00 | 1.00 |
| TL044 | self-signed-leaf | 5 | 0 | 0 | 1.00 | 1.00 |
| TL045 | path-length-violation | 10 | 0 | 0 | 1.00 | 1.00 |
| TL046 | bad-signature | 5 | 0 | 0 | 1.00 | 1.00 |
| TL047 | signature-not-checked | 5 | 0 | 0 | 1.00 | 1.00 |
| TL048 | root-in-bundle | 10 | 0 | 0 | 1.00 | 1.00 |
| TL049 | issuer-not-ca | 5 | 0 | 0 | 1.00 | 1.00 |
| TL060 | legacy-tls-version | 2 | 0 | 0 | 1.00 | 1.00 |
| TL061 | ssl-protocol-enabled | 2 | 0 | 0 | 1.00 | 1.00 |
| TL062 | weak-cipher | 6 | 0 | 0 | 1.00 | 1.00 |
| TL063 | cbc-cipher | 6 | 0 | 2 | 1.00 | 0.75 |
| TL064 | no-aead-cipher | 2 | 0 | 0 | 1.00 | 1.00 |
| TL065 | no-forward-secrecy | 2 | 0 | 0 | 1.00 | 1.00 |
| TL066 | hsts-missing | 2 | 0 | 0 | 1.00 | 1.00 |
| TL067 | hsts-short-max-age | 2 | 0 | 0 | 1.00 | 1.00 |
| TL068 | cert-chain-missing | 2 | 0 | 0 | 1.00 | 1.00 |
| TL069 | ocsp-stapling-off | 2 | 0 | 0 | 1.00 | 1.00 |
| TL070 | tls13-disabled | 2 | 0 | 0 | 1.00 | 1.00 |
| TL071 | tls-compression | 1 | 0 | 0 | 1.00 | 1.00 |

Corpus: 225 certs (45 cases x 5), 65 bundles, 33 configs.
Parser agreement: 5850/5850 field checks over 225 certs (26 fields each; cryptography refused 0). Disagreements: none.
Fuzz: 500 mutations, 147 parsed, 353 typed ParseError, 0 crashes.

**Parser agreement.** For every generated certificate the test suite and the eval compare 26 fields from tls-lint's parser with `cryptography`'s parse of the same DER: version, serial, signature algorithm OID, issuer and subject attributes, notBefore/notAfter, key type, key size, curve, RSA exponent, SAN DNS/IP/email/URI, basicConstraints, keyUsage, extKeyUsage, SKI, AKI, CRL distribution points, AIA, certificate policies, name constraints, SCT count and the extension OID set.

**Fuzzing.** `tests/test_fuzz.py` applies 400 seeded mutations (byte overwrites, truncation, insertion, deletion, length-octet tampering, bit flips) to generated certificates and asserts each one either parses (and lints without error) or raises `ParseError`. Any other exception fails the test. The eval runs 500.

## Limits

- **No revocation checking.** No OCSP or CRL is fetched; TL069 only reports whether stapling is configured.
- **No Certificate Transparency verification.** The SCT list is counted, not verified against logs.
- **No live handshake.** Config lints read what is written in the file. They do not know which OpenSSL build or nginx/Apache version will run it, how `include` files resolve, or what a keyword like `HIGH` or `DEFAULT` expands to. nginx's default protocol list is assumed to be TLS 1.2 + 1.3 (1.23.4+); Apache's default `all -SSLv3` is assumed when `SSLProtocol` is absent.
- **Not a path validator.** Chain checks cover order, linkage, signatures, CA flags and path length. They do not check name constraints against SANs, policy trees, or a system trust store (use `--trust` to supply anchors).
- **Signature coverage.** RSA PKCS#1 v1.5 is always checked. ECDSA and Ed25519 need the optional `cryptography` package; RSASSA-PSS, Ed448 and DSA are reported as not checked (TL047).
- **DN comparison** case-folds and collapses whitespace; it is not the full RFC 4518 string preparation.
- **Heuristics.** TL010 (serial entropy) can only see length, not randomness. TL024 (internal names) uses a fixed list of internal TLDs plus single-label names and non-global IPs.

## Development

```
python -m pip install -e ".[dev]"
python -m ruff check .
python -m pytest
python eval/run_eval.py
python eval/make_examples.py   # regenerate examples/ (public certs only)
```

Tests generate every key in memory; only public certificates are ever written, and only to pytest's temp dirs or `examples/`. `.gitignore` excludes `*.key`.

## Related projects

- [dns-zone-lint](https://github.com/chasebuilds/dns-zone-lint): offline DNS zone and email-auth record linter, including CAA.
- [ssh-audit-lite](https://github.com/chasebuilds/ssh-audit-lite): offline OpenSSH config, authorized_keys and known_hosts auditor.
- [csp-lab](https://github.com/chasebuilds/csp-lab): offline CSP and HTTP security header analyzer from saved HAR files.
- [nginx-lint](https://github.com/chasebuilds/nginx-lint): offline nginx config auditor with SARIF output
- [cert-inventory](https://github.com/chasebuilds/cert-inventory): offline certificate inventory, expiry calendar and owner runbooks

## License

MIT, see [LICENSE](LICENSE).
