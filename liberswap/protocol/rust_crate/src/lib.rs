pub use curv::BigInt;
use curv::elliptic::curves::{secp256_k1::Secp256k1, Point};
use serde::{Deserialize, Serialize};

pub const SECURITY_BITS: usize = 256;

pub mod party_one;
pub mod party_two;

#[cfg(test)]
mod test;
mod utilities;


#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Signature {
    pub s: BigInt,
    pub r: BigInt,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SchnorrSignature {
    pub r: Point<Secp256k1>,
    pub s: BigInt,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EncryptedSignature {
    pub sd_prime: BigInt,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EncryptedSchnorrSignature {
    pub r: Point<Secp256k1>,
    pub sd_prime: BigInt,
}

#[derive(Copy, PartialEq, Eq, Clone, Debug)]
pub enum Error {
    InvalidKey,
    InvalidSS,
    InvalidCom,
    InvalidSig,
    Phase5BadSum,
    Phase6Error,
}

