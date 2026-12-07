# 0005 Urgency scaling and the achievable readiness score

**Decision.**

- Urgency for key exchange is `clamp(mosca_ratio / saturation_ratio, 0.3, 1.0)` with `saturation_ratio = 2.0`, instead of clamping the ratio itself at 1.0.
- Secrecy lifetime is resolved per asset (asset setting, then cloud tag, then source default, then global default).
- Two readiness scores are stored: `readiness` (all open PQ findings) and `readiness_achievable` (excluding the Blocked wave). The Overview leads with the achievable score.

**Why.** With the original formula and default constants (10 + 3 years against a 10-year horizon), every internet endpoint without hybrid key exchange scored exactly 100, so the ranking could not separate them. Every organization also carries Blocked findings for public certificates, which held the single score down regardless of work done.

**Cost.** The default endpoint finding drops from Critical (100) to High (65) until a user or tag says the data is long-lived. `saturation_ratio` is a judgment call and should be tuned once real scans exist.
