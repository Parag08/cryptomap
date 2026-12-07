# 0003 Certificates keyed by certificate hash, keys by SPKI hash

**Decision.** A Certificate asset's natural key is the SHA-256 of the DER certificate. Its public key is a separate Key asset keyed by the SHA-256 of the SPKI, linked with `uses-key`. ACM and IAM observations carry both hashes, computed from the public certificate body.

**Why.** Keying certificates by SPKI merged a renewed certificate with its predecessor whenever the key was reused: one asset with two expiry dates, two serials and ambiguous expiry findings. The original ACM payload also had no fingerprint, so the planned correlation with the TLS probe could not have worked.

**Cost.** One more asset and link per certificate, and one extra read-only AWS call (`acm:GetCertificate`, which returns the public certificate only).
