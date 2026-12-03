# logos-kem-bench

What a post-quantum KEM would cost where the Logos stack encrypts to a node's long-term public key:
Blend layer encryption, Sphinx hops in the Mix protocol, and private-account outputs. These are
primitive costs applied to the published format sizes. No Logos code is run here.

Context: [logos-co/logos-lips#577](https://github.com/logos-co/logos-lips/issues/577).

## Method

- Rust, with `x25519-dalek` 2.x (the version the Logos node depends on), `ml-kem`, `x-wing`,
  `hqc-kem`, `frodo-kem` and `classic-mceliece-rust`. Exact versions are in `Cargo.lock` and
  `results/environment.txt`.
- 15 candidates: six single KEMs, the `x-wing` crate, and eight hybrids of two or three components
  joined by SHA3-256 over the secrets and ciphertexts, so the combiner is inside the measurement.
- 5 passes of 200 iterations. Every candidate is measured inside each iteration, in rotating order,
  so machine drift is common to all of them and cancels in the per-iteration ratio. Ratios moved by
  under 2% between passes.
- Sizes are read off the libraries' outputs, not typed in from the standards.

```
cargo run --release -- 5 200 > results/out.json
python apply.py results/out.json
```

## Results (3 December 2026)

Raw output: `results/kem-candidates-2026-12-03.json`. Applied to the format sizes in
logos-lips at `9a39508` (19313-byte Blend message with 3 layers and at most 124 messages read per
round; 4608-byte Sphinx packet with a 3984-byte payload and 3 hops; 1024-byte recommended peer
record). The 32-byte X25519 share each format already carries is not counted as added.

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

- X25519 + ML-KEM-768 is the only candidate that is cheap on every axis.
- ML-KEM-1024 fits Blend and does not fit a Sphinx packet at three hops.
- HQC-192 and FrodoKEM-976 add more bytes than a Blend message has.
- Classic McEliece has the only ciphertext small enough for Sphinx, at the price of a 524 kB key
  and the decapsulation time below.

## Limits

- One machine, one thread, Windows 11, Rust 1.95.0.
- The times for HQC, FrodoKEM and Classic McEliece come from pure Rust crates of uneven maturity
  (`hqc-kem` is a release candidate). They are not the schemes' best.
- `results/liboqs-speed-kem-2026-12-03.txt` is liboqs 0.16.0 on the same machine, portable C only
  (gcc 16.1, no AVX2 variant on this platform): Classic McEliece 460896f decapsulation about 39 ms,
  ML-KEM-768 decapsulation about 55 us. No AVX2 build of Classic McEliece was measured.
- The Blend column assumes one ciphertext per layer. If the public header needs one as well, it is
  four per message.
- Whether a service declaration can carry a key of hundreds of kB was not checked.

## Licence

MIT for the code, CC BY 4.0 for the results and this document.
