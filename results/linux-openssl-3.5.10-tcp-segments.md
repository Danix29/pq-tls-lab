| Scenario | Group | Eff. MSS | ClientHello segs | Server flight segs | Server flight B | Server TLS B | IW10 (10 segs) |
|---|---|--:|--:|--:|--:|--:|---|
| ECDSA P-256 · X25519 (leaf) | X25519 | 1448 B | 1 | 1 | 758 | 758 | Fits (1 segs) |
| ECDSA P-256 · X25519MLKEM768 (leaf) | X25519MLKEM768 | 1448 B | 1 | 2 | 1,844 | 1,844 | Fits (2 segs) |
| ECDSA P-256 · MLKEM1024 (leaf) | MLKEM1024 | 1448 B | 2 | 2 | 2,294 | 2,294 | Fits (2 segs) |
| ECDSA P-256 · SecP384r1MLKEM1024 (leaf) | SecP384r1MLKEM1024 | 1448 B | 2 | 2 | 2,389 | 2,389 | Fits (2 segs) |
| ML-DSA-65 · X25519MLKEM768 (leaf) | X25519MLKEM768 | 1448 B | 1 | 8 | 10,207 | 10,207 | Fits (8 segs) |
| ML-DSA-65 · X25519MLKEM768 (+1 CA) | X25519MLKEM768 | 1448 B | 1 | 12 | 15,837 | 15,837 | Exceeds (12 segs) |
| ML-DSA-87 · X25519MLKEM768 (+1 CA) | X25519MLKEM768 | 1448 B | 1 | 17 | 21,071 | 21,071 | Exceeds (17 segs) |

