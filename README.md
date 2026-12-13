# Is this you

Static pages for isthisyou.org.

## DNSSEC

`htdocs/validator.html` checks RRSIG signatures in the browser. It accepts DNSSEC algorithm 13 (ECDSAP256SHA256 / ES256, P-256, SHA-256) and algorithm 14 (ECDSAP384SHA384 / ES384, P-384, SHA-384). Any other algorithm is rejected. A signature is raw r||s: 64 bytes for ES256, 96 bytes for ES384.

`htdocs/zy8nBizE.html` generates a KSK and a ZSK and signs a zone. New keys default to algorithm 13 (ES256). Algorithm 14 (ES384) can be selected before the keys are generated. The DS digest is SHA-256 (digest type 2) for algorithm 13 and SHA-384 (digest type 4) for algorithm 14.

Signing and verification live in `htdocs/dnssec.js`.

## Tests

```
node --test test/dnssec.test.mjs
```
