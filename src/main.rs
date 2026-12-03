//! KEM candidates for "encrypt to a node's long-term public key", the shape
//! shared by Blend layer encryption, Sphinx hops and private-account outputs.
//!
//! Every candidate is measured inside each iteration, in rotating order, so
//! machine drift is common to all of them and cancels in the per-iteration
//! ratio. Lengths are read off real outputs.
//!
//!   cargo run --release -- [passes] [iterations]

use sha3::{Digest, Sha3_256};
use std::time::Instant;

mod kems;
use kems::*;

/// One KEM, with keys and ciphertexts kept in their own types.
pub trait Kem {
    type Pk;
    type Sk;
    type Ct;
    fn keygen() -> (Self::Pk, Self::Sk);
    fn encap(pk: &Self::Pk) -> (Self::Ct, Vec<u8>);
    fn decap(sk: &Self::Sk, ct: &Self::Ct) -> Vec<u8>;
    fn pk_bytes(pk: &Self::Pk) -> Vec<u8>;
    fn ct_bytes(ct: &Self::Ct) -> Vec<u8>;
}

/// Two KEMs side by side. The secret is SHA3-256 over both secrets and both
/// ciphertexts, so the cost of a combiner is inside the measurement.
pub struct Hybrid<A, B>(std::marker::PhantomData<(A, B)>);

impl<A: Kem, B: Kem> Kem for Hybrid<A, B> {
    type Pk = (A::Pk, B::Pk);
    type Sk = (A::Sk, B::Sk);
    type Ct = (A::Ct, B::Ct);
    fn keygen() -> (Self::Pk, Self::Sk) {
        let (a_pk, a_sk) = A::keygen();
        let (b_pk, b_sk) = B::keygen();
        ((a_pk, b_pk), (a_sk, b_sk))
    }
    fn encap(pk: &Self::Pk) -> (Self::Ct, Vec<u8>) {
        let (a_ct, a_ss) = A::encap(&pk.0);
        let (b_ct, b_ss) = B::encap(&pk.1);
        let ss = combine(&a_ss, &b_ss, &A::ct_bytes(&a_ct), &B::ct_bytes(&b_ct));
        ((a_ct, b_ct), ss)
    }
    fn decap(sk: &Self::Sk, ct: &Self::Ct) -> Vec<u8> {
        let a_ss = A::decap(&sk.0, &ct.0);
        let b_ss = B::decap(&sk.1, &ct.1);
        combine(&a_ss, &b_ss, &A::ct_bytes(&ct.0), &B::ct_bytes(&ct.1))
    }
    fn pk_bytes(pk: &Self::Pk) -> Vec<u8> {
        [A::pk_bytes(&pk.0), B::pk_bytes(&pk.1)].concat()
    }
    fn ct_bytes(ct: &Self::Ct) -> Vec<u8> {
        [A::ct_bytes(&ct.0), B::ct_bytes(&ct.1)].concat()
    }
}

fn combine(a_ss: &[u8], b_ss: &[u8], a_ct: &[u8], b_ct: &[u8]) -> Vec<u8> {
    let mut h = Sha3_256::new();
    for part in [a_ss, b_ss, a_ct, b_ct] {
        h.update((part.len() as u32).to_le_bytes());
        h.update(part);
    }
    h.finalize().to_vec()
}

const KEYGEN_EVERY: usize = 20;

/// A candidate behind one interface: `step(i)` runs one encapsulation and one
/// decapsulation (and a key generation every KEYGEN_EVERY steps) and returns
/// the times in microseconds: (keygen or NaN, encap, decap).
struct Candidate {
    name: &'static str,
    family: &'static str,
    pk_len: usize,
    ct_len: usize,
    step: Box<dyn FnMut(usize) -> [f64; 3]>,
}

fn candidate<K: Kem + 'static>(name: &'static str, family: &'static str) -> Candidate
where
    K::Pk: 'static,
    K::Sk: 'static,
{
    let (pk, sk) = K::keygen();
    let (ct, _) = K::encap(&pk);
    let (pk_len, ct_len) = (K::pk_bytes(&pk).len(), K::ct_bytes(&ct).len());
    let mut keys = (pk, sk);
    let step = Box::new(move |i: usize| {
        let mut keygen = f64::NAN;
        if i % KEYGEN_EVERY == 0 {
            let t = Instant::now();
            keys = K::keygen();
            keygen = t.elapsed().as_secs_f64() * 1e6;
        }
        let t = Instant::now();
        let (ct, ss_sender) = K::encap(&keys.0);
        let encap = t.elapsed().as_secs_f64() * 1e6;
        let t = Instant::now();
        let ss_receiver = K::decap(&keys.1, &ct);
        let decap = t.elapsed().as_secs_f64() * 1e6;
        assert_eq!(ss_sender, ss_receiver, "{name}: shared secrets differ");
        assert!(!ss_sender.is_empty());
        [keygen, encap, decap]
    });
    Candidate { name, family, pk_len, ct_len, step }
}

fn median(xs: &[f64]) -> f64 {
    let mut v: Vec<f64> = xs.iter().copied().filter(|x| !x.is_nan()).collect();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let m = v.len() / 2;
    if v.len() % 2 == 1 { v[m] } else { (v[m - 1] + v[m]) / 2.0 }
}

fn run(passes: usize, iters: usize) -> serde_json::Value {
    type X = X25519Kem;
    let mut cands = vec![
        candidate::<X>("X25519", "classical"),
        candidate::<MlKem768Kem>("ML-KEM-768", "module lattice"),
        candidate::<MlKem1024Kem>("ML-KEM-1024", "module lattice"),
        candidate::<Frodo976Kem>("FrodoKEM-976-SHAKE", "unstructured lattice"),
        candidate::<Hqc192Kem>("HQC-192", "codes (quasi-cyclic)"),
        candidate::<McElieceKem>("Classic-McEliece-460896f", "codes (Goppa)"),
        candidate::<XWing>("X-Wing (crate)", "classical + module lattice"),
        candidate::<Hybrid<X, MlKem768Kem>>("X25519 + ML-KEM-768", "classical + module lattice"),
        candidate::<Hybrid<X, MlKem1024Kem>>("X25519 + ML-KEM-1024", "classical + module lattice"),
        candidate::<Hybrid<X, Frodo976Kem>>("X25519 + FrodoKEM-976", "classical + unstructured lattice"),
        candidate::<Hybrid<X, Hqc192Kem>>("X25519 + HQC-192", "classical + codes"),
        candidate::<Hybrid<X, McElieceKem>>("X25519 + McEliece-460896f", "classical + codes"),
        candidate::<Hybrid<Hybrid<X, MlKem768Kem>, Hqc192Kem>>(
            "X25519 + ML-KEM-768 + HQC-192", "classical + module lattice + codes"),
        candidate::<Hybrid<Hybrid<X, MlKem768Kem>, McElieceKem>>(
            "X25519 + ML-KEM-768 + McEliece-460896f", "classical + module lattice + codes"),
        candidate::<Hybrid<Hybrid<X, MlKem768Kem>, Frodo976Kem>>(
            "X25519 + ML-KEM-768 + FrodoKEM-976", "classical + module lattice + unstructured lattice"),
    ];
    let n = cands.len();
    let base = cands.iter().position(|c| c.name == "X25519").unwrap();
    let hyb = cands.iter().position(|c| c.name == "X25519 + ML-KEM-768").unwrap();

    for i in 0..KEYGEN_EVERY { for c in cands.iter_mut() { (c.step)(i + 1); } }

    // per candidate, per pass: medians and paired ratios
    let mut per_pass: Vec<Vec<serde_json::Value>> = vec![Vec::new(); n];
    for pass in 0..passes {
        eprintln!("pass {}/{} ({} iterations x {} candidates)", pass + 1, passes, iters, n);
        let mut s = vec![vec![[0f64; 3]; iters]; n];
        for i in 0..iters {
            for k in 0..n {
                let c = (i + k) % n;
                s[c][i] = (cands[c].step)(i);
            }
        }
        for c in 0..n {
            let col = |op: usize| s[c].iter().map(|r| r[op]).collect::<Vec<_>>();
            let ratio = |op: usize, to: usize| {
                median(&(0..iters).map(|i| s[c][i][op] / s[to][i][op]).collect::<Vec<_>>())
            };
            per_pass[c].push(serde_json::json!({
                "keygenUs": median(&col(0)), "encapUs": median(&col(1)), "decapUs": median(&col(2)),
                "encapOverX25519": ratio(1, base), "decapOverX25519": ratio(2, base),
                "encapOverHybrid768": ratio(1, hyb), "decapOverHybrid768": ratio(2, hyb),
            }));
        }
    }
    let across = |c: usize, key: &str| {
        let v: Vec<f64> = per_pass[c].iter().map(|p| p[key].as_f64().unwrap()).collect();
        let (lo, hi) = v.iter().fold((f64::MAX, f64::MIN), |(l, h), x| (l.min(*x), h.max(*x)));
        serde_json::json!({ "median": median(&v), "range": [lo, hi] })
    };
    let keys = ["keygenUs", "encapUs", "decapUs", "encapOverX25519", "decapOverX25519",
                "encapOverHybrid768", "decapOverHybrid768"];
    let out: Vec<serde_json::Value> = (0..n).map(|c| {
        let mut o = serde_json::json!({
            "name": cands[c].name, "family": cands[c].family,
            "publicKeyBytes": cands[c].pk_len, "ciphertextBytes": cands[c].ct_len,
            "perPass": per_pass[c],
        });
        for k in keys { o[k] = across(c, k); }
        o
    }).collect();
    serde_json::json!({ "passes": passes, "iterations": iters, "keygenEvery": KEYGEN_EVERY, "candidates": out })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let passes = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(5);
    let iters = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(200);
    // Classic McEliece needs a large stack.
    let report = std::thread::Builder::new()
        .stack_size(256 * 1024 * 1024)
        .spawn(move || run(passes, iters))
        .unwrap()
        .join()
        .unwrap();
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
}
