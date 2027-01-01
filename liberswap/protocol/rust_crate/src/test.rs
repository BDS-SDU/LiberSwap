use crate::{party_one, party_two};
use curv::arithmetic::traits::Samplable;
use curv::arithmetic::Converter;
use curv::elliptic::curves::{secp256_k1::Secp256k1, Point, Scalar};
use curv::BigInt;
use hex::decode;
use std::mem;

#[test]
fn test_two_party_schnorr_sign() {

    let start_time = std::time::Instant::now();


    // Assuming party1 and party2 have previously worked with KeyGen, the results are as follows:
    // party1 owns a private stake party2 owns a private stake
    let (_, _comm_witness, keypair_party1) = party_one::keygen::first_message();
    let (party_two_private_share_gen, keypair_party2) = party_two::keygen::first_message();

    //gen skHE  and paillier keypair.encrypted_share
    // let keypair =
    //     party_one::PaillierKeyPair::generate_keypair_and_encrypted_share(&keypair_party1);

    // creating the ephemeral private shares:

    let (eph_party_one_first_message, r1) = party_one::schnorr_sign::first_message();
    
    let (p2_presign_msg1, p2_presign_local1) =
        party_two::schnorr_sign::first_message();


    let message = "0x5b1c44e98e2d1ad7f289fa8dbfad6b7100632b69f3f4029f5c5cc2bb12638ed7";
  
    // generating adaptor witness (y)
    let y = Scalar::<Secp256k1>::random();
    let y_pub = party_two::schnorr_sign::gen_y_pub(&y);

    let pubkey =
        party_one::keygen::compute_schnorr_pubkey(&keypair_party1, &party_two_private_share_gen.public_share);
    

    let partial_sig = party_two::schnorr_sign::second_message(
        p2_presign_local1.k2_commit,
        &pubkey,
        &eph_party_one_first_message,
        &keypair_party2,
        &eph_party_one_first_message.public_share,
        &p2_presign_local1.k2_pair,
        &message,
        &y_pub,
    ).unwrap();


    /*pVf(pk,m,Y,pre_sig): 
    pk: party_two_first_message.pk_commitment
    m
    */
    let _ = party_one::schnorr_sign::verify_commitments_and_dlog_proof(
        &p2_presign_msg1,
        &partial_sig.comm_witness,
    )
        .expect("failed to verify commitments and DLog proof");


    let encrypted_sig = party_one::schnorr_sign::second_message(
        &r1,
        &p2_presign_local1.k2_pair.public_share,
        &y_pub,
        &pubkey,
        &keypair_party1,
        &partial_sig.s,
        &message,
    );

    
    let signature = party_two::schnorr_sign::decrypt_signature(&encrypted_sig, &y);

    
    party_one::verify_schnorr_signature(&signature, &pubkey, &message).expect("Invalid signature");

    let y_check = party_one::schnorr_sign::recover_witness(encrypted_sig, &signature);

    assert_eq!(y_check, y);
}

#[test]
fn test_two_party_two_y_schnorr_sign() {
    println!("test_two_party_two_y_schnorr_sign");

    let (_, _comm_witness, keypair_party1) = party_one::keygen::first_message();
    let (party_two_private_share_gen, keypair_party2) = party_two::keygen::first_message();


    let (eph_party_one_first_message, r1) = party_one::schnorr_sign::first_message();
    
    let (p2_presign_msg1, p2_presign_local1) =
        party_two::schnorr_sign::first_message();


    let message = "0x5b1c44e98e2d1ad7f289fa8dbfad6b7100632b69f3f4029f5c5cc2bb12638ed7";
  

    // generating adaptor witness (y)
    let y_one = Scalar::<Secp256k1>::random();
    let y_pub_one = party_one::schnorr_sign::gen_y_pub(&y_one);

    let y_two = Scalar::<Secp256k1>::random();
    let y_pub_two = party_two::schnorr_sign::gen_y_pub(&y_two);

    let y = y_one + y_two;
    let y_pub = y_pub_one.clone() + y_pub_two.clone();

    println!("Size of y_pub: {} bytes", mem::size_of_val(&y_pub));
    println!("Size of y_pub_one: {} bytes", mem::size_of_val(&y_pub_one));
    println!("Size of y_pub_two: {} bytes", mem::size_of_val(&y_pub_two));

    let pubkey =
        party_one::keygen::compute_schnorr_pubkey(&keypair_party1, &party_two_private_share_gen.public_share);
    
    println!("test 1");
    let start_time = std::time::Instant::now();

    let partial_sig = party_two::schnorr_sign::second_message(
        p2_presign_local1.k2_commit,
        &pubkey,
        &eph_party_one_first_message,
        &keypair_party2,
        &eph_party_one_first_message.public_share,
        &p2_presign_local1.k2_pair,
        &message,
        &y_pub,

    ).unwrap();
    println!("Size of eph_party_one_first_message: {} bytes", mem::size_of_val(&eph_party_one_first_message));


    let _ = party_one::schnorr_sign::verify_commitments_and_dlog_proof(
        &p2_presign_msg1,
        &partial_sig.comm_witness,
    )
        .expect("failed to verify commitments and DLog proof");

    println!("Size of p2_presign_msg1: {} bytes", mem::size_of_val(&p2_presign_msg1));
    println!("Size of partial_sig: {} bytes", mem::size_of_val(&partial_sig.comm_witness));


    let encrypted_sig = party_one::schnorr_sign::second_message(
        &r1,
        &p2_presign_local1.k2_pair.public_share,
        &y_pub,
        &pubkey,
        &keypair_party1,
        &partial_sig.s,
        &message,
    );
    println!("Size of partial_sig: {} bytes", mem::size_of_val(&partial_sig.s));
    println!("Size of p2_presign_local1.k2_pair.public_share: {} bytes", mem::size_of_val(&p2_presign_local1.k2_pair.public_share));


    let elapsed_time = start_time.elapsed();
    println!("Test ran in: {:?}", elapsed_time);


    println!("test 2");
    let start_time = std::time::Instant::now();

    let signature = party_two::schnorr_sign::decrypt_signature(&encrypted_sig, &y);
    println!("Size of encrypted_sig: {} bytes", mem::size_of_val(&encrypted_sig));

    let elapsed_time = start_time.elapsed();
    println!("Test ran in: {:?}", elapsed_time);
    
    party_one::verify_schnorr_signature(&signature, &pubkey, &message).expect("Invalid signature");

    println!("test 3");
    let start_time = std::time::Instant::now();

    let y_check = party_one::schnorr_sign::recover_witness(encrypted_sig, &signature);

    let elapsed_time = start_time.elapsed();
    println!("Test ran in: {:?}", elapsed_time);

    assert_eq!(y_check, y);
}

#[test]
fn test_two_party_ecdsa_sign() {
    // assume party1 and party2 engaged with KeyGen in the past resulting in
    // party1 owning private share and paillier key-pair
    // party2 owning private share and paillier encryption of party1 share
    let (_, _comm_witness, keypair_party1) = party_one::keygen::first_message();
    let (party_two_private_share_gen, keypair_party2) = party_two::keygen::first_message();

    let keypair =
        party_one::PaillierKeyPair::generate_keypair_and_encrypted_share(&keypair_party1);

    // generating adaptor witness (y)
    let y = Scalar::<Secp256k1>::random();

    // creating the ephemeral private shares:
    let (p2_presign_msg1, p2_presign_local1) =
        party_two::sign::first_message(&y);
    let (eph_party_one_first_message, r1) = party_one::sign::first_message();

    let hex_message = "897d9e6739a2e04f85f45ff5acb13fa3d85c5b872cb3b94c9fe923b9a39b4260";
    let message = BigInt::from_hex(&hex_message).expect("failed to bigint");
    let partial_sig = party_two::sign::second_message(
        p2_presign_local1.k2_commit,
        &eph_party_one_first_message,
        &keypair.ek,
        &keypair.encrypted_share,
        &keypair_party2,
        &p2_presign_local1.k2_pair,
        &eph_party_one_first_message.public_share,
        &p2_presign_local1.k3_pair,
        &message,
    ).unwrap();

    let _ = party_one::sign::verify_commitments_and_dlog_proof(
        &p2_presign_msg1,
        &partial_sig.comm_witness,
    )
        .expect("failed to verify commitments and DLog proof");

    let party1_private = party_one::Party1Private::set_private_key(&keypair_party1, &keypair);


    let encrypted_sig = party_one::sign::second_message(
        &party1_private,
        &keypair_party1.public_share,
        &partial_sig.c3,
        &r1,
        &partial_sig.comm_witness.public_share,
        &p2_presign_local1.k3_pair.public_share,
        &message,
    );
    let signature = party_two::sign::decrypt_signature(&encrypted_sig, &y, &r1.public_share, &p2_presign_local1.k3_pair.secret_share);

    let pubkey =
        party_one::keygen::compute_pubkey(&keypair_party1, &party_two_private_share_gen.public_share);
    party_one::verify_signature(&signature, &pubkey, &message).expect("Invalid signature");

    let (y_check,yy_check) = party_one::sign::recover_witness(encrypted_sig, &signature);

    assert!((&y_check == &y || &yy_check == &y), "Both y_check and yy_check do not match y");
}

#[test]
fn test_two_party_two_y_ecdsa_sign() {
    // assume party1 and party2 engaged with KeyGen in the past resulting in
    // party1 owning private share and paillier key-pair
    // party2 owning private share and paillier encryption of party1 share
    let (_, _comm_witness, keypair_party1) = party_one::keygen::first_message();
    let (party_two_private_share_gen, keypair_party2) = party_two::keygen::first_message();

    let keypair =
        party_one::PaillierKeyPair::generate_keypair_and_encrypted_share(&keypair_party1);

    // generating adaptor witness (y)
    let y_one = Scalar::<Secp256k1>::random();
    let y_pub_one = party_one::ecdsa_sign::gen_y_pub(&y_one);

    let y_two = Scalar::<Secp256k1>::random();
    let y_pub_two = party_two::ecdsa_sign::gen_y_pub(&y_two);

    println!("test 0");
    let start_time = std::time::Instant::now();

    let y = y_one + y_two;

    let elapsed_time = start_time.elapsed();
    println!("Test ran in: {:?}", elapsed_time);

    println!("test 0-0");
    let start_time = std::time::Instant::now();

    let y_pub = y_pub_one.clone() + y_pub_two.clone();

    let elapsed_time = start_time.elapsed();
    println!("Test ran in: {:?}", elapsed_time);

    println!("Size of y_pub: {} bytes", mem::size_of_val(&y_pub));
    println!("Size of y_pub_one: {} bytes", mem::size_of_val(&y_pub_one));
    println!("Size of y_pub_two: {} bytes", mem::size_of_val(&y_pub_two));

    let pubkey =
    party_one::keygen::compute_pubkey(&keypair_party1, &party_two_private_share_gen.public_share);
    let party1_private = party_one::Party1Private::set_private_key(&keypair_party1, &keypair);


    println!("test 1");
    let start_time = std::time::Instant::now();

    // creating the ephemeral private shares:
    let (p2_presign_msg1, p2_presign_local1,p2_ecckaypair,R1,R1_prime) =
        party_two::ecdsa_sign::commit_to_y_dlog_relation(&y_pub);

    let (_, p1_presign_local1,p1_ecckaypair,R0,R0_prime) =
        party_one::ecdsa_sign::commit_to_y_dlog_relation(&y_pub);

    
    let hex_message = "897d9e6739a2e04f85f45ff5acb13fa3d85c5b872cb3b94c9fe923b9a39b4260";
    let message = BigInt::from_hex(&hex_message).expect("failed to bigint");

    let partial_sig = party_two::ecdsa_sign::second_message(
        &pubkey,
        &party1_private.x1,
        &R0,
        &R0_prime,
        &p1_presign_local1.d_log_proof,
        &y_pub,
        &p2_ecckaypair.secret_share,
        &keypair.ek,
        &keypair.encrypted_share,
        &keypair_party2,
        &p2_ecckaypair,
        &message,
    ).unwrap();

    // &R0_prime,pai_0
    
    println!("Size of &R0: {} bytes", mem::size_of_val(&R0));
    println!("Size of &R0_prime: {} bytes", mem::size_of_val(&R0_prime));
    println!("Size of p1_presign_local1.d_log_proof: {} bytes", mem::size_of_val(&p1_presign_local1.d_log_proof));

    let _ = party_one::ecdsa_sign::verify_commitments_and_dlog_proof(
        &y_pub,
        &p2_presign_msg1,
        &p2_presign_local1,
    ).expect("failed to verify commitments and DLog proof");

    println!("Size of p2_presign_msg1: {} bytes", mem::size_of_val(&p2_presign_msg1));
    println!("Size of p2_presign_local1: {} bytes", mem::size_of_val(&p2_presign_local1));


    let encrypted_sig = party_one::ecdsa_sign::second_message(
        &R1,
        &R1_prime,
        &party1_private,
        &pubkey,
        &partial_sig.c_prime,
        &p1_ecckaypair,
        &message,
    );

    println!("Size of &R1: {} bytes", mem::size_of_val(&R1));
    println!("Size of &R1_prime: {} bytes", mem::size_of_val(&R1_prime));
    println!("Size of partial_sig.c_prime: {} bytes", mem::size_of_val(&partial_sig.c_prime));

    let elapsed_time = start_time.elapsed();
    println!("Test ran in: {:?}", elapsed_time);

    println!("test 2");
    let start_time = std::time::Instant::now();

    let signature = party_two::ecdsa_sign::decrypt_signature(&encrypted_sig, &y, &R0_prime, &p2_ecckaypair.secret_share);

    println!("Size of encrypted_sig: {} bytes", mem::size_of_val(&encrypted_sig));

    println!("Size of signature: {} bytes", mem::size_of_val(&signature));

    let elapsed_time = start_time.elapsed();
    println!("Test ran in: {:?}", elapsed_time);


    party_one::verify_signature(&signature, &pubkey, &message).expect("Invalid signature");

    println!("test 3");
    let start_time = std::time::Instant::now();

    let (y_check,yy_check) = party_one::sign::recover_witness(encrypted_sig, &signature);

    let elapsed_time = start_time.elapsed();
    println!("Test ran in: {:?}", elapsed_time);



    assert!((&y_check == &y || &yy_check == &y), "Both y_check and yy_check do not match y")
}