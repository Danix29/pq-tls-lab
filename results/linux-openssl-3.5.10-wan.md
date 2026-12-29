| Scenario | LAN 1 ms | Regional 25 ms | Transatlantic 100 ms | Bursts (100 ms) | Server segs (100 ms) | Mobile 60 ms, 1% loss p50 (p90) |
|---|--:|--:|--:|--:|--:|--:|
| ECDSA P-256 · X25519 (leaf) | 7.3 ms | 57.7 ms | 205.3 ms | 1 | 1 | 125.1 (125.8) ms |
| ECDSA P-256 · X25519MLKEM768 (leaf) | 8.2 ms | 57.7 ms | 206.1 ms | 1 | 2 | 125.5 (126.4) ms |
| ECDSA P-256 · MLKEM1024 (leaf) | 7.7 ms | 56.5 ms | 205.7 ms | 1 | 2 | 125.8 (1145.6) ms |
| ML-DSA-65 · X25519MLKEM768 (leaf) | 8.9 ms | 60.6 ms | 208.0 ms | 1 | 8 | 128.1 (191.5) ms |
| ML-DSA-65 · X25519MLKEM768 (+1 CA) | 10.1 ms | 83.4 ms | 306.6 ms | 2 | 12 | 186.9 (188.0) ms |
| ML-DSA-65 · X25519MLKEM768 (+2 CAs) | 12.6 ms | 87.3 ms | 308.5 ms | 2 | 15 | 188.8 (192.7) ms |
| ML-DSA-87 · X25519MLKEM768 (+1 CA) | 12.3 ms | 87.3 ms | 308.5 ms | 2 | 15 | 188.9 (192.6) ms |
