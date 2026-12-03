//! Adapters from each crate's API to the `Kem` trait.

use crate::Kem;

pub struct X25519Kem;
impl Kem for X25519Kem {
    type Pk = x25519_dalek::PublicKey;
    type Sk = x25519_dalek::StaticSecret;
    type Ct = x25519_dalek::PublicKey;
    fn keygen() -> (Self::Pk, Self::Sk) {
        let sk = x25519_dalek::StaticSecret::random_from_rng(rand08::rngs::OsRng);
        ((&sk).into(), sk)
    }
    fn encap(pk: &Self::Pk) -> (Self::Ct, Vec<u8>) {
        let eph = x25519_dalek::StaticSecret::random_from_rng(rand08::rngs::OsRng);
        let ct = x25519_dalek::PublicKey::from(&eph);
        (ct, eph.diffie_hellman(pk).as_bytes().to_vec())
    }
    fn decap(sk: &Self::Sk, ct: &Self::Ct) -> Vec<u8> {
        sk.diffie_hellman(ct).as_bytes().to_vec()
    }
    fn pk_bytes(pk: &Self::Pk) -> Vec<u8> { pk.as_bytes().to_vec() }
    fn ct_bytes(ct: &Self::Ct) -> Vec<u8> { ct.as_bytes().to_vec() }
}

macro_rules! rustcrypto_kem {
    ($name:ident, $kem:ty) => {
        pub struct $name;
        impl Kem for $name {
            type Pk = <$kem as ml_kem::kem::Kem>::EncapsulationKey;
            type Sk = <$kem as ml_kem::kem::Kem>::DecapsulationKey;
            type Ct = ml_kem::kem::Ciphertext<$kem>;
            fn keygen() -> (Self::Pk, Self::Sk) {
                use ml_kem::kem::Kem as _;
                let (dk, ek) = <$kem>::generate_keypair();
                (ek, dk)
            }
            fn encap(pk: &Self::Pk) -> (Self::Ct, Vec<u8>) {
                use ml_kem::kem::Encapsulate as _;
                let (ct, ss) = pk.encapsulate();
                (ct, ss.to_vec())
            }
            fn decap(sk: &Self::Sk, ct: &Self::Ct) -> Vec<u8> {
                use ml_kem::kem::Decapsulate as _;
                sk.decapsulate(ct).to_vec()
            }
            fn pk_bytes(pk: &Self::Pk) -> Vec<u8> {
                use ml_kem::kem::KeyExport as _;
                pk.to_bytes().to_vec()
            }
            fn ct_bytes(ct: &Self::Ct) -> Vec<u8> { ct.to_vec() }
        }
    };
}
rustcrypto_kem!(MlKem768Kem, ml_kem::MlKem768);
rustcrypto_kem!(MlKem1024Kem, ml_kem::MlKem1024);
rustcrypto_kem!(XWing, x_wing::XWingKem);

pub struct Frodo976Kem;
const FRODO: frodo_kem::Algorithm = frodo_kem::Algorithm::FrodoKem976Shake;
impl Kem for Frodo976Kem {
    type Pk = frodo_kem::EncryptionKey;
    type Sk = frodo_kem::DecryptionKey;
    type Ct = frodo_kem::Ciphertext;
    fn keygen() -> (Self::Pk, Self::Sk) {
        FRODO.generate_keypair(&mut getrandom::rand_core::UnwrapErr(getrandom::SysRng))
    }
    fn encap(pk: &Self::Pk) -> (Self::Ct, Vec<u8>) {
        let (ct, ss) = FRODO
            .encapsulate_with_rng(pk, &mut getrandom::rand_core::UnwrapErr(getrandom::SysRng))
            .unwrap();
        (ct, ss.value().to_vec())
    }
    fn decap(sk: &Self::Sk, ct: &Self::Ct) -> Vec<u8> {
        FRODO.decapsulate(sk, ct).unwrap().0.value().to_vec()
    }
    fn pk_bytes(pk: &Self::Pk) -> Vec<u8> { pk.value().to_vec() }
    fn ct_bytes(ct: &Self::Ct) -> Vec<u8> { ct.value().to_vec() }
}

pub struct Hqc192Kem;
impl Kem for Hqc192Kem {
    type Pk = hqc_kem::EncapsulationKey<hqc_kem::Hqc192Params>;
    type Sk = hqc_kem::DecapsulationKey<hqc_kem::Hqc192Params>;
    type Ct = hqc_kem::Ciphertext<hqc_kem::Hqc192Params>;
    fn keygen() -> (Self::Pk, Self::Sk) {
        use hqc_kem::HqcKem as _;
        hqc_kem::Hqc192::generate_key(&mut rand10::rng())
    }
    fn encap(pk: &Self::Pk) -> (Self::Ct, Vec<u8>) {
        let (ct, ss) = pk.encapsulate(&mut rand10::rng());
        let ss: &[u8] = ss.as_ref();
        (ct, ss.to_vec())
    }
    fn decap(sk: &Self::Sk, ct: &Self::Ct) -> Vec<u8> {
        let ss = sk.decapsulate(ct);
        let ss: &[u8] = ss.as_ref();
        ss.to_vec()
    }
    fn pk_bytes(pk: &Self::Pk) -> Vec<u8> { let b: &[u8] = pk.as_ref(); b.to_vec() }
    fn ct_bytes(ct: &Self::Ct) -> Vec<u8> { let b: &[u8] = ct.as_ref(); b.to_vec() }
}

pub struct McElieceKem;
impl Kem for McElieceKem {
    type Pk = classic_mceliece_rust::PublicKey<'static>;
    type Sk = classic_mceliece_rust::SecretKey<'static>;
    type Ct = classic_mceliece_rust::Ciphertext;
    fn keygen() -> (Self::Pk, Self::Sk) {
        classic_mceliece_rust::keypair_boxed(&mut rand08::thread_rng())
    }
    fn encap(pk: &Self::Pk) -> (Self::Ct, Vec<u8>) {
        let (ct, ss) = classic_mceliece_rust::encapsulate_boxed(pk, &mut rand08::thread_rng());
        (ct, ss.as_array().to_vec())
    }
    fn decap(sk: &Self::Sk, ct: &Self::Ct) -> Vec<u8> {
        classic_mceliece_rust::decapsulate_boxed(ct, sk).as_array().to_vec()
    }
    fn pk_bytes(pk: &Self::Pk) -> Vec<u8> { pk.as_array().to_vec() }
    fn ct_bytes(ct: &Self::Ct) -> Vec<u8> { ct.as_array().to_vec() }
}
