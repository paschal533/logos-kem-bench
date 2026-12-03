| Candidate | Added per layer or hop | Blend message | Sphinx payload left (3 hops) | Key to publish | Fits a 1,024 B peer record | Encap (us) | Decap (us) | Decap x124 per round (ms) |
|---|---:|---:|---:|---:|:---:|---:|---:|---:|
| X25519 | 0 B | +0 B (+0.0%) | 3,984 B | +0 B | yes | 78 | 53 | 6.6 |
| X-Wing (crate) | 1,088 B | +3,264 B (+16.9%) | 720 B | +1,184 B | no | 167 | 256 | 31.8 |
| X25519 + ML-KEM-768 | 1,088 B | +3,264 B (+16.9%) | 720 B | +1,184 B | no | 160 | 162 | 20.1 |
| X25519 + ML-KEM-1024 | 1,568 B | +4,704 B (+24.4%) | does not fit | +1,568 B | no | 196 | 206 | 25.6 |
| X25519 + FrodoKEM-976 | 15,792 B | +47,376 B (+245.3%) | does not fit | +15,632 B | no | 10117 | 10147 | 1258.2 |
| X25519 + HQC-192 | 8,978 B | +26,934 B (+139.5%) | does not fit | +4,514 B | no | 1357 | 1989 | 246.7 |
| X25519 + McEliece-460896f | 156 B | +468 B (+2.4%) | 3,516 B | +524,160 B | no | 145 | 28507 | 3534.9 |
| X25519 + ML-KEM-768 + HQC-192 | 10,066 B | +30,198 B (+156.4%) | does not fit | +5,698 B | no | 1421 | 2089 | 259.1 |
| X25519 + ML-KEM-768 + McEliece-460896f | 1,244 B | +3,732 B (+19.3%) | 252 B | +525,344 B | no | 232 | 28613 | 3548.0 |
| X25519 + ML-KEM-768 + FrodoKEM-976 | 16,880 B | +50,640 B (+262.2%) | does not fit | +16,816 B | no | 10243 | 10199 | 1264.7 |
