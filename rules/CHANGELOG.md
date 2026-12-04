# Rule Set Changelog

## 1.0.0 (2026-12-05)
- Full NSA CNSA 2.0 coverage across key establishment (`ML-KEM-1024`, FIPS 203), general digital signatures (`ML-DSA-87`, FIPS 204), software & firmware signing (`LMS` / `XMSS`, NIST SP 800-208), symmetric encryption (`AES-256-GCM`, FIPS 197), and cryptographic hashing (`SHA-384` / `SHA-512`, FIPS 180-4) with `QBOM-HASH-001` flagging MD5, SHA-1, and SHA-256.
- Starter pack covering TLS key exchange, legacy TLS protocols, cloud managed-edge policies, IPsec / IKEv2 (RFC 9370), authentication/certificate signatures (`signature_track`), Grover-weakened symmetric ciphers, non-CNSA 2.0 hashes, and quantum-safe (`none`) assets.
- Cited against NSA PP-26-4956, NSA CNSA 2.0, NIST FIPS 180-4/197/203/204/205, NIST SP 800-208, NIST IR 8547, IETF RFC 9370, and CISA Quantum-Readiness guidance.
