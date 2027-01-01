use std::cmp;

use centipede::juggling::proof_system::{Helgamalsegmented, Witness};
use centipede::juggling::segmentation::Msegmentation;
use curv::arithmetic::traits::*;
use curv::cryptographic_primitives::commitments::hash_commitment::HashCommitment;
use curv::cryptographic_primitives::commitments::traits::Commitment;
use curv::cryptographic_primitives::hashing::{Digest, DigestExt};
use curv::cryptographic_primitives::proofs::sigma_dlog::*;
use curv::cryptographic_primitives::proofs::sigma_ec_ddh::*;
use curv::cryptographic_primitives::proofs::ProofError;
use curv::elliptic::curves::{secp256_k1::Secp256k1, Point, Scalar};
use curv::BigInt;
use paillier::Paillier;
use paillier::{Decrypt, EncryptWithChosenRandomness, KeyGeneration};
use paillier::{DecryptionKey, EncryptionKey, Randomness, RawCiphertext, RawPlaintext};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::party_two::{sign::PreSignMsg1 as Party2PreSignMsg1};
use crate::party_two::{ecdsa_sign::PreSignMsg1 as Party2EcdsaPreSignMsg1};
use crate::party_two::DlogCommWitness as Party2DlogCommWitness;
use crate::party_two::{schnorr_sign::PreSignMsg1 as Party2PreSchnorrSignMsg1};
use crate::party_two::sign::PreSignMsg2 as Party2PreSignMsg2;
use crate::SECURITY_BITS;

use crate::utilities::mta::MessageB;
use crate::utilities::zk_pdl_with_slack::PDLwSlackProof;
use crate::utilities::zk_pdl_with_slack::PDLwSlackStatement;
use crate::utilities::zk_pdl_with_slack::PDLwSlackWitness;
use zk_paillier::zkproofs::{CompositeDLogProof, DLogStatement, NiCorrectKeyProof};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EcKeyPair {
    pub public_share: Point<Secp256k1>,
    pub secret_share: Scalar<Secp256k1>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommWitness {
    pub pk_commitment_blind_factor: BigInt,
    pub zk_pok_blind_factor: BigInt,
    pub public_share: Point<Secp256k1>,
    pub d_log_proof: DLogProof<Secp256k1, Sha256>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PaillierKeyPair {
    pub ek: EncryptionKey,
    dk: DecryptionKey,
    pub encrypted_share: BigInt,
    randomness: BigInt,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SignatureRecid {
    pub s: BigInt,
    pub r: BigInt,
    pub recid: u8,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Party1PartialAdaptor {
    pub sd_prime: BigInt,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Party1Private {
    pub x1: Scalar<Secp256k1>,
    paillier_priv: DecryptionKey,
    c_key_randomness: BigInt,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PDLFirstMessage {
    pub c_hat: BigInt,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PDLdecommit {
    pub q_hat: Point<Secp256k1>,
    pub blindness: BigInt,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PDLSecondMessage {
    pub decommit: PDLdecommit,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EphEcKeyPair {
    pub public_share: Point<Secp256k1>,
    secret_share: Scalar<Secp256k1>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EccKeyPair {
    pub public_share: Point<Secp256k1>,
    pub secret_share: Scalar<Secp256k1>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DlogCommWitness {
    pub pk_commitment_blind_factor: BigInt,
    pub zk_pok_blind_factor: BigInt,
    pub public_share: Point<Secp256k1>,
    pub d_log_proof: ECDDHProof<Secp256k1, Sha256>,
    pub c: Point<Secp256k1>, //c = secret_share * base_point2
}

pub mod keygen {
    use super::*;

    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub struct KeyGenMsg1 {
        pub pk_commitment: BigInt,
        pub zk_pok_commitment: BigInt,
        pub public_share: Point<Secp256k1>
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub struct KeyGenMsg2 {
        pub comm_witness: CommWitness,
        pub ek: EncryptionKey,
        pub c_key: BigInt,
        pub correct_key_proof: NiCorrectKeyProof,
        pub pdl_statement: PDLwSlackStatement,
        pub pdl_proof: PDLwSlackProof,
        pub composite_dlog_proof: CompositeDLogProof,
    }

    pub fn first_message() -> (KeyGenMsg1, CommWitness, EcKeyPair) {
        let base = Point::generator();

        let secret_share = Scalar::<Secp256k1>::random();

        let public_share = base * &secret_share;

        // println!("public_share: {:?}", public_share);

        let d_log_proof = DLogProof::<Secp256k1, Sha256>::prove(&secret_share);
        // we use hash based commitment
        let pk_commitment_blind_factor = BigInt::sample(SECURITY_BITS);
        let pk_commitment =
            HashCommitment::<Sha256>::create_commitment_with_user_defined_randomness(
                &BigInt::from_bytes(public_share.to_bytes(true).as_ref()),
                &pk_commitment_blind_factor,
            );

        let zk_pok_blind_factor = BigInt::sample(SECURITY_BITS);
        let zk_pok_commitment =
            HashCommitment::<Sha256>::create_commitment_with_user_defined_randomness(
                &BigInt::from_bytes(d_log_proof.pk_t_rand_commitment.to_bytes(true).as_ref()),
                &zk_pok_blind_factor,
            );
        let ec_key_pair = EcKeyPair {
            public_share,
            secret_share,
        };
        (
            KeyGenMsg1 {
                pk_commitment,
                zk_pok_commitment,
                public_share: ec_key_pair.public_share.clone(),
            },
            CommWitness {
                pk_commitment_blind_factor,
                zk_pok_blind_factor,
                public_share: ec_key_pair.public_share.clone(),
                d_log_proof,
            },
            ec_key_pair,
        )
    }

    pub fn second_message(
        comm_witness: CommWitness,
        ec_key_pair_party1: &EcKeyPair,
        proof: &DLogProof<Secp256k1, Sha256>
    ) -> Result<(KeyGenMsg2, PaillierKeyPair, Party1Private), ProofError> {
        let comm_witness = verify_and_decommit(comm_witness, proof)?;

        let paillier_key_pair =
            PaillierKeyPair::generate_keypair_and_encrypted_share(&ec_key_pair_party1);

        // party one set her private key:
        let party_one_private = Party1Private::set_private_key(&ec_key_pair_party1, &paillier_key_pair);

        let (pdl_statement, pdl_proof, composite_dlog_proof) = PaillierKeyPair::pdl_proof(&party_one_private, &paillier_key_pair);

        let correct_key_proof = PaillierKeyPair::generate_ni_proof_correct_key(&paillier_key_pair);

        Ok((
            KeyGenMsg2 {
                comm_witness,
                ek: paillier_key_pair.ek.clone(),
                c_key: paillier_key_pair.encrypted_share.clone(),
                correct_key_proof,
                pdl_statement,
                pdl_proof,
                composite_dlog_proof,
            },
            paillier_key_pair,
            party_one_private,
        ))
    }

    fn verify_and_decommit(
        comm_witness: CommWitness,
        proof: &DLogProof<Secp256k1, Sha256>,
    ) -> Result<CommWitness, ProofError> {
        DLogProof::verify(proof)?;
        Ok(comm_witness)
    }

    pub fn compute_pubkey(
        local_private: &EcKeyPair,
        other_share_public_share: &Point<Secp256k1>,
    ) -> Point<Secp256k1> {
        other_share_public_share * &local_private.secret_share
    }

    pub fn compute_schnorr_pubkey(
        local_private: &EcKeyPair,
        other_share_public_share: &Point<Secp256k1>,
    ) -> Point<Secp256k1> {
        other_share_public_share + &local_private.public_share
    }
}

impl Party1Private {
    pub fn set_private_key(ec_key: &EcKeyPair, paillier_key: &PaillierKeyPair) -> Party1Private {
        Party1Private {
            x1: ec_key.secret_share.clone(),
            paillier_priv: paillier_key.dk.clone(),
            c_key_randomness: paillier_key.randomness.clone(),
        }
    }

    pub fn refresh_private_key(
        party_one_private: &Party1Private,
        factor: &BigInt,
    ) -> (
        EncryptionKey,
        BigInt,
        Party1Private,
        NiCorrectKeyProof,
        PDLwSlackStatement,
        PDLwSlackProof,
        CompositeDLogProof,
    ) {
        let (ek_new, dk_new) = Paillier::keypair().keys();
        let randomness = Randomness::sample(&ek_new);
        let factor_fe = Scalar::<Secp256k1>::from(&*factor);
        let x1_new = &party_one_private.x1 * factor_fe;
        let c_key_new = Paillier::encrypt_with_chosen_randomness(
            &ek_new,
            RawPlaintext::from(x1_new.to_bigint()),
            &randomness,
        )
        .0
        .into_owned();
        let correct_key_proof_new = NiCorrectKeyProof::proof(&dk_new, None);

        let paillier_key_pair = PaillierKeyPair {
            ek: ek_new.clone(),
            dk: dk_new.clone(),
            encrypted_share: c_key_new.clone(),
            randomness: randomness.0.clone(),
        };

        let party_one_private_new = Party1Private {
            x1: x1_new,
            paillier_priv: dk_new,
            c_key_randomness: randomness.0,
        };

        let (pdl_statement, pdl_proof, composite_dlog_proof) =
            PaillierKeyPair::pdl_proof(&party_one_private_new, &paillier_key_pair);

        (
            ek_new,
            c_key_new,
            party_one_private_new,
            correct_key_proof_new,
            pdl_statement,
            pdl_proof,
            composite_dlog_proof,
        )
    }

    // used for verifiable recovery
    pub fn to_encrypted_segment(
        &self,
        segment_size: usize,
        num_of_segments: usize,
        pub_ke_y: &Point<Secp256k1>,
        g: &Point<Secp256k1>,
    ) -> (Witness, Helgamalsegmented) {
        Msegmentation::to_encrypted_segments(&self.x1, &segment_size, num_of_segments, pub_ke_y, g)
    }

    // used to transform lindell master key to gg18 master key
    pub fn to_mta_message_b(
        &self,
        message_b: MessageB,
    ) -> Result<(Scalar<Secp256k1>, BigInt), crate::Error> {
        message_b.verify_proofs_get_alpha(&self.paillier_priv, &self.x1)
    }
}

impl PaillierKeyPair {
    pub fn generate_keypair_and_encrypted_share(keygen: &EcKeyPair) -> PaillierKeyPair {
        let (ek, dk) = Paillier::keypair().keys();
        let randomness = Randomness::sample(&ek);

        let encrypted_share = Paillier::encrypt_with_chosen_randomness(
            &ek,
            RawPlaintext::from(keygen.secret_share.to_bigint()),
            &randomness,
        )
        .0
        .into_owned();

        PaillierKeyPair {
            ek,
            dk,
            encrypted_share,
            randomness: randomness.0,
        }
    }

    pub fn generate_encrypted_share_from_fixed_paillier_keypair(
        ek: &EncryptionKey,
        dk: &DecryptionKey,
        keygen: &EcKeyPair,
    ) -> PaillierKeyPair {
        let randomness = Randomness::sample(ek);

        let encrypted_share = Paillier::encrypt_with_chosen_randomness(
            ek,
            RawPlaintext::from(keygen.secret_share.to_bigint()),
            &randomness,
        )
        .0
        .into_owned();

        PaillierKeyPair {
            ek: ek.clone(),
            dk: dk.clone(),
            encrypted_share,
            randomness: randomness.0,
        }
    }

    pub fn generate_ni_proof_correct_key(paillier_context: &PaillierKeyPair) -> NiCorrectKeyProof {
        NiCorrectKeyProof::proof(&paillier_context.dk, None)
    }

    pub fn pdl_proof(
        party1_private: &Party1Private,
        paillier_key_pair: &PaillierKeyPair,
    ) -> (PDLwSlackStatement, PDLwSlackProof, CompositeDLogProof) {
        let (n_tilde, h1, h2, xhi) = generate_h1_h2_n_tilde();
        let dlog_statement = DLogStatement {
            N: n_tilde,
            g: h1,
            ni: h2,
        };
        let composite_dlog_proof = CompositeDLogProof::prove(&dlog_statement, &xhi);

        // Generate PDL with slack statement, witness and proof
        let pdl_w_slack_statement = PDLwSlackStatement {
            ciphertext: paillier_key_pair.encrypted_share.clone(),
            ek: paillier_key_pair.ek.clone(),
            Q: Point::generator() * &party1_private.x1,
            G: Point::generator().to_point(),
            h1: dlog_statement.g.clone(),
            h2: dlog_statement.ni.clone(),
            N_tilde: dlog_statement.N,
        };

        let pdl_w_slack_witness = PDLwSlackWitness {
            x: party1_private.x1.clone(),
            r: party1_private.c_key_randomness.clone(),
        };

        let pdl_w_slack_proof = PDLwSlackProof::prove(&pdl_w_slack_witness, &pdl_w_slack_statement);
        (
            pdl_w_slack_statement,
            pdl_w_slack_proof,
            composite_dlog_proof,
        )
    }
}

pub mod sign {
    use super::*;


    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub struct PreSignMsg1 {
        pub d_log_proof: ECDDHProof<Secp256k1, Sha256>,
        pub public_share: Point<Secp256k1>,
        pub c: Point<Secp256k1>, //c = secret_share * base_point2
    }


    // P1's  first massage (phase 1)
    pub fn first_message() -> (PreSignMsg1, EphEcKeyPair) {
        let base = Point::generator();
        let k1 = Scalar::<Secp256k1>::random();
        //todo!!!
        let R1 = &*base * &k1;
        let h = Point::<Secp256k1>::base_point2();

        let c = h * &k1;
        let w = ECDDHWitness {
            x: k1.clone(),
        };
        let delta = ECDDHStatement {
            g1: base.to_point(),
            h1: R1.clone(),
            g2: h.clone(),
            h2: c.clone(),
        };
        let d_log_proof = ECDDHProof::prove(&w, &delta);
        let ec_key_pair = EphEcKeyPair {
            public_share: R1.clone(),
            secret_share: k1,
        };
        (
            PreSignMsg1 {
                d_log_proof,
                public_share: R1,
                c,
            },
            ec_key_pair,
        )
    }

    // P1's second message (phase 4)
    pub fn verify_commitments_and_dlog_proof(
        party_two_first_message: &Party2PreSignMsg1,
        party_two_second_message_comm_witness: &crate::party_two::DlogCommWitness,
    ) -> Result<(), ProofError> {
        let party_two_pk_commitment = &party_two_first_message.pk_commitment;
        let party_two_zk_pok_commitment = &party_two_first_message.zk_pok_commitment;
        let party_two_zk_pok_blind_factor =
            &party_two_second_message_comm_witness.zk_pok_blind_factor;
        let party_two_public_share = &party_two_second_message_comm_witness.public_share;
        let party_two_pk_commitment_blind_factor = &party_two_second_message_comm_witness
            .pk_commitment_blind_factor;
        let party_two_d_log_proof = &party_two_second_message_comm_witness.d_log_proof;
        let mut flag = true;
        if party_two_pk_commitment
            != &HashCommitment::<Sha256>::create_commitment_with_user_defined_randomness(
            &BigInt::from_bytes(party_two_public_share.to_bytes(true).as_ref()),
            party_two_pk_commitment_blind_factor,
        )
        {
            flag = false
        }
        if party_two_zk_pok_commitment
            != &HashCommitment::<Sha256>::create_commitment_with_user_defined_randomness(
            &Sha256::new()
                .chain_points([&party_two_d_log_proof.a1, &party_two_d_log_proof.a2])
                .result_bigint(),
            party_two_zk_pok_blind_factor,
        )
        {
            flag = false
        }

        if !flag {
            return Err(ProofError);
        }

        let delta = ECDDHStatement {
            g1: Point::generator().to_point(),
            h1: party_two_public_share.clone(),
            g2: Point::<Secp256k1>::base_point2().clone(),
            h2: party_two_second_message_comm_witness.c.clone(),
        };
        party_two_d_log_proof.verify(&delta)?;
        Ok(())
    }

    // P1's second message (phase 5)
    pub fn second_message(
        party_one_private: &Party1Private,
        party_one_public: &Point<Secp256k1>,
        partial_sig_c3: &BigInt,
        k1: &EphEcKeyPair,
        ephemeral_other_public_share: &Point<Secp256k1>,
        r3_pub: &Point<Secp256k1>,
        message: &BigInt,
    ) -> crate::EncryptedSignature {
        // compute r = k1 * R3
        let r = r3_pub * &k1.secret_share;
        let rx = Scalar::<Secp256k1>::from_bigint(&r.x_coord().unwrap()
            .mod_floor(Scalar::<Secp256k1>::group_order()));

        println!("sign Value of  p1 rx: {:?}", r.x_coord().unwrap()
        .mod_floor(Scalar::<Secp256k1>::group_order()).clone());

        let s_tag = Paillier::decrypt(
            &party_one_private.paillier_priv,
            &RawCiphertext::from(partial_sig_c3),
        )
            .0;
        let s_prime = Scalar::<Secp256k1>::from_bigint(&s_tag.mod_floor(Scalar::<Secp256k1>::group_order()));

        // compute U = r * Q + m * G.
        let r_q = party_one_public * &rx;
        let m_gen = Point::<Secp256k1>::generator() * Scalar::<Secp256k1>::from_bigint(&message);
        let u = r_q + m_gen;

        if *ephemeral_other_public_share == u {
            panic!("invalid pre-signature")
        }

        let k1_inv = k1.secret_share.invert().unwrap();

        let sd_prime = k1_inv * &s_prime;


        crate::EncryptedSignature { sd_prime: sd_prime.to_bigint() }
    }

    pub fn recover_witness(adaptor: crate::EncryptedSignature, signature: &crate::Signature) -> (Scalar<Secp256k1>, Scalar<Secp256k1>) {

        let ss = Scalar::<Secp256k1>::group_order().clone() - signature.s.clone(); 

        // compute s^(-1).
        let s_inv = Scalar::<Secp256k1>::from_bigint(&signature.s).invert().unwrap();
        let ss_inv = Scalar::<Secp256k1>::from_bigint(&ss).invert().unwrap();

        // compute t = (s * s''^(-1))^(-1)
        let sd_prime = Scalar::<Secp256k1>::from_bigint(&adaptor.sd_prime);
        let y = s_inv * &sd_prime;
        let yy = ss_inv * &sd_prime;
        // let yy = ss_inv * sd_prime;
        
        (y, yy)
    }
}

pub mod ecdsa_sign {
    use super::*;


    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub struct PreSignMsg1 {
        pub pk_commitment: BigInt,
        pub zk_pok_commitment: BigInt,
    }

    // P1's second message (phase 4)
    pub fn verify_commitments_and_dlog_proof(
        Y: &Point<Secp256k1>,
        pre_sign_msg1: &Party2EcdsaPreSignMsg1,
        dlog_comm_witness: &Party2DlogCommWitness,
    ) -> Result<(), ProofError> {
        let pk_commitment = &pre_sign_msg1.pk_commitment;           //  R1 
        let zk_pok_commitment = &pre_sign_msg1.zk_pok_commitment;   //  (a1, a2) 
        let pk_commitment_blind_factor = &dlog_comm_witness.pk_commitment_blind_factor;
        let zk_pok_blind_factor = &dlog_comm_witness.zk_pok_blind_factor;
    
        // R1 public_share  R1' dlog_comm_witness.c
        let public_share = &dlog_comm_witness.public_share; // R1
        let r1_prime = &dlog_comm_witness.c;               // R1'
        let d_log_proof = &dlog_comm_witness.d_log_proof;
    
        // ==============
        // 1. vrf pk_commitment
        // ==============
        //  to_bytes(false) or to_bytes(true)
        //  to_bytes(false)
        let computed_pk_commitment =
            HashCommitment::<Sha256>::create_commitment_with_user_defined_randomness(
                &BigInt::from_bytes(&public_share.to_bytes(false)),
                pk_commitment_blind_factor,
            );
        if &computed_pk_commitment != pk_commitment {
            return Err(ProofError);
        }
    
        // ==============
        // 2. vrf zk_pok_commitment
        // ==============
        //  a1, a2  DLog  ECDDHProof { a1, a2, ... }
        let a1a2_hash = Sha256::new()
            .chain_points([&d_log_proof.a1, &d_log_proof.a2])
            .result_bigint();
        let computed_zk_pok_commitment =
            HashCommitment::<Sha256>::create_commitment_with_user_defined_randomness(
                &a1a2_hash,
                zk_pok_blind_factor,
            );
        if &computed_zk_pok_commitment != zk_pok_commitment {
            return Err(ProofError);
        }
    
        // ==============
        // 3.  (DLog Proof)
        // ==============
        //  statement
        //   g1 = G,  h1 = R1,  g2 = Y,   h2 = R1'
        //  k2, R1 = k2 * G and R1' = k2 * Y
        let delta = ECDDHStatement {
            g1: Point::generator().to_point(),
            h1: public_share.clone(),
            g2: Y.clone(),
            h2: r1_prime.clone(),
        };
        // fail
        d_log_proof.verify(&delta)?;
    
        Ok(())
    }

    // P1's second message (phase 5)
    pub fn second_message(
        R1: &Point<Secp256k1>,
        R1_prime: &Point<Secp256k1>,

        party_one_private: &Party1Private,
        public_key: &Point<Secp256k1>,
        partial_sig_c3: &BigInt,
        k1:&EccKeyPair,
        message: &BigInt,
    ) -> crate::EncryptedSignature {
        // compute r = k1 * R3
        let r = R1_prime.clone() * &k1.secret_share;

        let rx = Scalar::<Secp256k1>::from_bigint(&r.x_coord().unwrap()
            .mod_floor(Scalar::<Secp256k1>::group_order()));

        let s_tag = Paillier::decrypt(
            &party_one_private.paillier_priv,
            &RawCiphertext::from(partial_sig_c3),
        )
            .0;
        let s_prime = Scalar::<Secp256k1>::from_bigint(&s_tag.mod_floor(Scalar::<Secp256k1>::group_order()));

        // compute U = r * Q + m * G.
        let r_q = public_key * &rx ;
        let m_gen = Point::<Secp256k1>::generator() * Scalar::<Secp256k1>::from_bigint(&message);
        let u = r_q + m_gen;

        if s_prime.clone() * R1.clone() != u {
            panic!("invalid pre-signature")
        }
        
        let k1_inv = k1.secret_share.invert().unwrap();

        let sd_prime = k1_inv * &s_prime;


        crate::EncryptedSignature { sd_prime: sd_prime.to_bigint() }
    }

    pub fn recover_witness(adaptor: crate::EncryptedSignature, signature: &crate::Signature) -> (Scalar<Secp256k1>, Scalar<Secp256k1>) {

        let ss = Scalar::<Secp256k1>::group_order().clone() - signature.s.clone(); 

        // compute s^(-1).
        let s_inv = Scalar::<Secp256k1>::from_bigint(&signature.s).invert().unwrap();
        let ss_inv = Scalar::<Secp256k1>::from_bigint(&ss).invert().unwrap();

        // compute t = (s * s''^(-1))^(-1)
        let sd_prime = Scalar::<Secp256k1>::from_bigint(&adaptor.sd_prime);
        let y = s_inv * &sd_prime;
        let yy = ss_inv * &sd_prime;
        // let yy = ss_inv * sd_prime;
        
        (y, yy)
    }

    pub fn gen_y_pub(
        y: &Scalar::<Secp256k1>,
    ) -> Point::<Secp256k1> {
        let g = Point::generator();
        let y_pub = y *g;
        y_pub
    }

    pub fn commit_to_y_dlog_relation(
        Y: &Point<Secp256k1>,
    ) -> (PreSignMsg1, DlogCommWitness, EccKeyPair,Point<Secp256k1>,Point<Secp256k1>) {
        //  h
        let h = Point::<Secp256k1>::base_point2();
    
        //  G 
        let G = Point::generator();
    
        //  r1 = discrete_log(R1, G)
        let k2 = Scalar::<Secp256k1>::random();
        let R1 = k2.clone() * G;
        let R1_prime = k2.clone() * Y;

        let witness = ECDDHWitness {
            x: k2.clone(),
        };
        let delta = ECDDHStatement {
            g1: G.to_point(),
            h1: R1.clone(),
            g2: Y.clone(),
            h2: R1_prime.clone(),
        };
        let d_log_proof = ECDDHProof::prove(&witness, &delta);
    
        let pk_commitment_blind_factor = BigInt::sample(256);
        let pk_commitment = HashCommitment::<Sha256>::create_commitment_with_user_defined_randomness(
            &BigInt::from_bytes(R1.to_bytes(false).as_ref()),
            &pk_commitment_blind_factor,
        );
    
        let zk_pok_blind_factor = BigInt::sample(SECURITY_BITS);
        let zk_pok_commitment =
        HashCommitment::<Sha256>::create_commitment_with_user_defined_randomness(
            &Sha256::new()
                .chain_points([&d_log_proof.a1, &d_log_proof.a2])
                .result_bigint(),
            &zk_pok_blind_factor,
        );
    

        let ec_key_pair = EccKeyPair {
            public_share: R1.clone(),
            secret_share: k2.clone(),
        };
    
        (
            PreSignMsg1 {
                pk_commitment,
                zk_pok_commitment,
            },
            DlogCommWitness {
                pk_commitment_blind_factor,
                zk_pok_blind_factor,
                public_share: ec_key_pair.public_share.clone(),
                d_log_proof,
                c: h.clone(),
            },
            ec_key_pair,
            R1.clone(),
            R1_prime.clone(),
        )
    }

    fn verify_dlog_proof(
        R0: &Point<Secp256k1>,
        R0_prime: &Point<Secp256k1>,
        proof: &ECDDHProof<Secp256k1, Sha256>,
        Y: &Point<Secp256k1>,
    ) -> Result<(), ProofError> {
        // G 
        let G = Point::<Secp256k1>::generator();
    
        // stmt
        let stmt = ECDDHStatement {
            g1: G.to_point(),
            h1: R0.clone(),
            g2: Y.clone(),
            h2: R0_prime.clone(),
        };
    
        proof.verify(&stmt)
    }
}

pub mod schnorr_sign {
    use crate::party_two;

    use super::*;

    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub struct PreSignMsg1 {
        pub d_log_proof: ECDDHProof<Secp256k1, Sha256>,
        pub public_share: Point<Secp256k1>,
        pub c: Point<Secp256k1>, //c = secret_share * base_point2
    }

    // P1's  first massage (phase 1)
    pub fn first_message() -> (PreSignMsg1, EphEcKeyPair) {
        let base = Point::generator();
        let k1 = Scalar::<Secp256k1>::random();
        //todo!!!
        let R1 = &*base * &k1;
        let h = Point::<Secp256k1>::base_point2();

        let c = h * &k1;
        let w = ECDDHWitness {
            x: k1.clone(),
        };
        let delta = ECDDHStatement {
            g1: base.to_point(),
            h1: R1.clone(),
            g2: h.clone(),
            h2: c.clone(),
        };
        let d_log_proof = ECDDHProof::prove(&w, &delta);
        let ec_key_pair = EphEcKeyPair {
            public_share: R1.clone(),
            secret_share: k1,
        };
        (
            PreSignMsg1 {
                d_log_proof,
                public_share: R1,
                c,
            },
            ec_key_pair,
        )
    }

    pub fn second_message(
        r1:&EphEcKeyPair,
        k2_pair_pub:&Point<Secp256k1>,
        y_pub:&Point<Secp256k1>,
        pubkey: &Point<Secp256k1>,
        party_one_keypair: &EcKeyPair,
        partial_sig_s: &Scalar<Secp256k1>,
        message: &str,
    ) -> crate::EncryptedSchnorrSignature {

        let r1 = r1.clone();
        // Challenge generation
        let mut e_challenge: [u8;32] = [0u8;32];
        let mut hasher = Sha256::new();
        
        hasher.update(pubkey.to_bytes(false).as_ref());
        

        let tt = r1.public_share.clone() + k2_pair_pub.clone() + y_pub;
        hasher.update(tt.to_bytes(false).as_ref());
        println!("second_message tt: {:?}", tt.clone());

        hasher.update(message.as_bytes());
        e_challenge.copy_from_slice(hasher.finalize().as_slice());

        let e: Scalar<Secp256k1> = match Scalar::from_bytes(&e_challenge) {
            Ok(value) => value,
            Err(e) => {
                panic!("Failed to deserialize Scalar: {:?}", e);
            }
        };

        let g = Point::generator();
        if partial_sig_s * g != k2_pair_pub.clone() + &e * (pubkey - party_one_keypair.secret_share.clone() * g){
            panic!("invalid pre-signature");
        }

        let s_prime = partial_sig_s + r1.secret_share.clone() + &e * party_one_keypair.secret_share.clone();

        let q = Scalar::<Secp256k1>::group_order();
        let sd_prime = s_prime.to_bigint() % q;

        crate::EncryptedSchnorrSignature { 
            r:tt,
            sd_prime: sd_prime,
        }
    }

    pub fn verify_commitments_and_dlog_proof(
        party_two_first_message: &Party2PreSchnorrSignMsg1,
        party_two_second_message_comm_witness: &crate::party_two::DlogCommWitness,
    ) -> Result<(), ProofError> {
        let party_two_pk_commitment = &party_two_first_message.pk_commitment;
        let party_two_zk_pok_commitment = &party_two_first_message.zk_pok_commitment;
        let party_two_zk_pok_blind_factor =
            &party_two_second_message_comm_witness.zk_pok_blind_factor;
        let party_two_public_share = &party_two_second_message_comm_witness.public_share;
        let party_two_pk_commitment_blind_factor = &party_two_second_message_comm_witness
            .pk_commitment_blind_factor;
        let party_two_d_log_proof = &party_two_second_message_comm_witness.d_log_proof;
        let mut flag = true;
        if party_two_pk_commitment
            != &HashCommitment::<Sha256>::create_commitment_with_user_defined_randomness(
            &BigInt::from_bytes(party_two_public_share.to_bytes(true).as_ref()),
            party_two_pk_commitment_blind_factor,
        )
        {
            flag = false
        }
        if party_two_zk_pok_commitment
            != &HashCommitment::<Sha256>::create_commitment_with_user_defined_randomness(
            &Sha256::new()
                .chain_points([&party_two_d_log_proof.a1, &party_two_d_log_proof.a2])
                .result_bigint(),
            party_two_zk_pok_blind_factor,
        )
        {
            flag = false
        }

        if !flag {
            return Err(ProofError);
        }

        let delta = ECDDHStatement {
            g1: Point::generator().to_point(),
            h1: party_two_public_share.clone(),
            g2: Point::<Secp256k1>::base_point2().clone(),
            h2: party_two_second_message_comm_witness.c.clone(),
        };
        party_two_d_log_proof.verify(&delta)?;
        Ok(())
    }

    pub fn recover_witness(adaptor: crate::EncryptedSchnorrSignature, signature: &crate::SchnorrSignature) -> Scalar<Secp256k1> {
        let y = signature.s.clone() - adaptor.sd_prime.clone();
        let y_scalar = Scalar::<Secp256k1>::from_bigint(&y);
        y_scalar
    }

    pub fn gen_y_pub(
        y: &Scalar::<Secp256k1>,
    ) -> Point::<Secp256k1> {
        let g = Point::generator();
        let y_pub = y *g;
        y_pub
    }
    
}
pub fn verify_signature(
    signature: &crate::Signature,
    pubkey: &Point<Secp256k1>,
    message: &BigInt,
) -> Result<(), crate::Error> {
    let s_fe = Scalar::<Secp256k1>::from(&signature.s);
    let rx_fe = Scalar::<Secp256k1>::from(&signature.r);

    let s_inv_fe = s_fe.invert().unwrap();
    let e_fe: Scalar<Secp256k1> =
        Scalar::<Secp256k1>::from(&message.mod_floor(Scalar::<Secp256k1>::group_order()));
    let u1 = Point::generator() * e_fe * &s_inv_fe;
    let u2 = &*pubkey * rx_fe * &s_inv_fe;

    // second condition is against malleability
    let rx_bytes = &BigInt::to_bytes(&signature.r)[..];
    let u1_plus_u2_bytes = &BigInt::to_bytes(&(u1 + u2).x_coord().unwrap())[..];

    if rx_bytes.ct_eq(u1_plus_u2_bytes).unwrap_u8() == 1
        && signature.s < Scalar::<Secp256k1>::group_order() - signature.s.clone()
    {
        Ok(())
    } else {
        Err(crate::Error::InvalidSig)
    }
}

pub fn verify_schnorr_signature(
    signature: &crate::SchnorrSignature,
    pubkey: &Point<Secp256k1>,
    message: &str,
) -> Result<(), crate::Error> {
    let g = Point::<Secp256k1>::generator();

    let s = Scalar::<Secp256k1>::from(&signature.s);
    let sG = s * g;
    println!("verify_schnorr_signature sG: {:?}", sG);

    let mut e_challenge: [u8;32] = [0u8;32];
    let mut hasher = Sha256::new();
    
    hasher.update(pubkey.to_bytes(false).as_ref());
    
    let tt =  signature.r.clone();

    hasher.update(tt.to_bytes(false).as_ref());

    hasher.update(message.as_bytes());
    e_challenge.copy_from_slice(hasher.finalize().as_slice());

    let e: Scalar<Secp256k1> = match Scalar::from_bytes(&e_challenge) {
        Ok(value) => value,
        Err(e) => {
            panic!("Failed to deserialize Scalar: {:?}", e);
        }
    };
    
    println!("verify_schnorr_signature r+e*pk: {:?}", tt.clone() + e.clone() * pubkey);
    if sG == tt + e.clone() * pubkey
    {
        Ok(())
    } else {
        Err(crate::Error::InvalidSig)
    }
}

pub fn generate_h1_h2_n_tilde() -> (BigInt, BigInt, BigInt, BigInt) {
    //note, should be safe primes:
    // let (ek_tilde, dk_tilde) = Paillier::keypair_safe_primes().keys();;
    let (ek_tilde, dk_tilde) = Paillier::keypair().keys();
    let one = BigInt::one();
    let phi = (&dk_tilde.p - &one) * (&dk_tilde.q - &one);
    let h1 = BigInt::sample_below(&phi);
    let s = BigInt::from(2).pow(256_u32);
    let xhi = BigInt::sample_below(&s);
    let h1_inv = BigInt::mod_inv(&h1, &ek_tilde.n).unwrap();
    let h2 = BigInt::mod_pow(&h1_inv, &xhi, &ek_tilde.n);

    (ek_tilde.n, h1, h2, xhi)
}
