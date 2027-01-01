use curv::arithmetic::Converter;
use curv::elliptic::curves::{secp256_k1::Secp256k1, Point, Scalar};
use curv::BigInt;
use serde_json::{json, Value};
use std::env;
use std::time::{Duration, Instant};
use two_party_adaptor::{party_one, party_two};

const DEFAULT_ECDSA_MESSAGE: &str =
    "897d9e6739a2e04f85f45ff5acb13fa3d85c5b872cb3b94c9fe923b9a39b4260";
const DEFAULT_SCHNORR_MESSAGE: &str =
    "0x5b1c44e98e2d1ad7f289fa8dbfad6b7100632b69f3f4029f5c5cc2bb12638ed7";

struct Config {
    scheme: String,
    message: Option<String>,
}

fn main() {
    let config = match parse_args(env::args().skip(1).collect()) {
        Ok(config) => config,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    };

    let export = match config.scheme.as_str() {
        "ecdsa" => export_ecdsa(config.message.as_deref()),
        "schnorr" => export_schnorr(config.message.as_deref()),
        other => Err(format!("unsupported scheme: {other}")),
    };

    match export {
        Ok(payload) => println!("{}", serde_json::to_string(&payload).unwrap()),
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    }
}

fn parse_args(args: Vec<String>) -> Result<Config, String> {
    let mut scheme = String::from("ecdsa");
    let mut message = None;
    let mut index = 0;

    while index < args.len() {
        match args[index].as_str() {
            "--scheme" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| String::from("missing value for --scheme"))?;
                scheme = value.to_lowercase();
            }
            "--message" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| String::from("missing value for --message"))?;
                message = Some(value.clone());
            }
            "--help" | "-h" => {
                return Err(String::from(
                    "usage: cargo run --bin export_presign_payload -- --scheme <ecdsa|schnorr> [--message <value>]",
                ));
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        index += 1;
    }

    Ok(Config { scheme, message })
}

fn export_ecdsa(message_override: Option<&str>) -> Result<Value, String> {
    let total_start = Instant::now();
    let key_setup_start = Instant::now();
    let (_, _, keypair_party1) = party_one::keygen::first_message();
    let (party_two_private_share_gen, keypair_party2) = party_two::keygen::first_message();

    let keypair =
        party_one::PaillierKeyPair::generate_keypair_and_encrypted_share(&keypair_party1);

    let y = Scalar::<Secp256k1>::random();
    let y_pub = scalar_public_point(&y);
    let key_setup_elapsed = key_setup_start.elapsed();

    let presign_start = Instant::now();
    let (p2_presign_msg1, p2_presign_local1) = party_two::sign::first_message(&y);
    let (eph_party_one_first_message, r1) = party_one::sign::first_message();

    let message_hex = message_override.unwrap_or(DEFAULT_ECDSA_MESSAGE);
    let message_clean = message_hex.trim_start_matches("0x");
    let message = BigInt::from_hex(message_clean).map_err(|_| String::from("invalid ECDSA message hex"))?;

    let partial_sig = party_two::sign::second_message(
        p2_presign_local1.k2_commit.clone(),
        &eph_party_one_first_message,
        &keypair.ek,
        &keypair.encrypted_share,
        &keypair_party2,
        &p2_presign_local1.k2_pair,
        &eph_party_one_first_message.public_share,
        &p2_presign_local1.k3_pair,
        &message,
    )
    .map_err(|_| String::from("party two ECDSA pre-sign second_message failed"))?;

    party_one::sign::verify_commitments_and_dlog_proof(
        &p2_presign_msg1,
        &partial_sig.comm_witness,
    )
    .map_err(|_| String::from("party one ECDSA commitment verification failed"))?;
    let presign_elapsed = presign_start.elapsed();

    let final_sign_start = Instant::now();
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

    let signature = party_two::sign::decrypt_signature(
        &encrypted_sig,
        &y,
        &r1.public_share,
        &p2_presign_local1.k3_pair.secret_share,
    );
    let final_sign_elapsed = final_sign_start.elapsed();

    let pubkey =
        party_one::keygen::compute_pubkey(&keypair_party1, &party_two_private_share_gen.public_share);

    let verify_start = Instant::now();
    let signature_verified = party_one::verify_signature(&signature, &pubkey, &message).is_ok();
    let (y_check, yy_check) = party_one::sign::recover_witness(encrypted_sig.clone(), &signature);
    let witness_recovered = y_check == y || yy_check == y;
    let verify_elapsed = verify_start.elapsed();
    let total_elapsed = total_start.elapsed();

    Ok(json!({
        "source": "protocol",
        "scheme": "ECDSA",
        "curve": "secp256k1",
        "message": format!("0x{}", message_clean),
        "combined_pubkey_hex": point_hex(&pubkey, false),
        "key_share_payload": {
            "scheme": "ECDSA",
            "curve": "secp256k1",
            "party_one_public_share_hex": point_hex(&keypair_party1.public_share, true),
            "party_two_public_share_hex": point_hex(&party_two_private_share_gen.public_share, true),
            "combined_pubkey_hex": point_hex(&pubkey, false),
        },
        "pre_signature_payload": {
            "scheme": "ECDSA",
            "curve": "secp256k1",
            "message_hex": format!("0x{}", message_clean),
            "adaptor_signature": {
                "sd_prime_hex": bigint_hex(&encrypted_sig.sd_prime),
            },
            "partial_signature": {
                "c3_hex": bigint_hex(&partial_sig.c3),
                "k3_public_hex": point_hex(&partial_sig.K3, true),
                "message_hex": bigint_hex(&partial_sig.message),
            },
            "public_nonce": {
                "party_one_r1_hex": point_hex(&r1.public_share, true),
                "party_two_k2_hex": point_hex(&partial_sig.comm_witness.public_share, true),
                "party_two_k3_hex": point_hex(&p2_presign_local1.k3_pair.public_share, true),
            },
            "y_public_hex": point_hex(&y_pub, true),
            "combined_pubkey_hex": point_hex(&pubkey, false),
        },
        "final_signature": {
            "r_hex": bigint_hex(&signature.r),
            "s_hex": bigint_hex(&signature.s),
        },
        "verification": {
            "signature_verified": signature_verified,
            "witness_recovered": witness_recovered,
        },
        "computation_metrics": {
            "key_setup_ms": duration_ms(key_setup_elapsed),
            "presign_ms": duration_ms(presign_elapsed),
            "final_signature_ms": duration_ms(final_sign_elapsed),
            "verification_ms": duration_ms(verify_elapsed),
            "total_ms": duration_ms(total_elapsed),
        }
    }))
}

fn export_schnorr(message_override: Option<&str>) -> Result<Value, String> {
    let total_start = Instant::now();
    let key_setup_start = Instant::now();
    let (_, _, keypair_party1) = party_one::keygen::first_message();
    let (party_two_private_share_gen, keypair_party2) = party_two::keygen::first_message();
    let key_setup_elapsed = key_setup_start.elapsed();

    let presign_start = Instant::now();
    let (eph_party_one_first_message, r1) = party_one::schnorr_sign::first_message();
    let (p2_presign_msg1, p2_presign_local1) = party_two::schnorr_sign::first_message();

    let message = message_override.unwrap_or(DEFAULT_SCHNORR_MESSAGE).to_string();
    let y = Scalar::<Secp256k1>::random();
    let y_pub = party_two::schnorr_sign::gen_y_pub(&y);

    let pubkey = party_one::keygen::compute_schnorr_pubkey(
        &keypair_party1,
        &party_two_private_share_gen.public_share,
    );

    let partial_sig = party_two::schnorr_sign::second_message(
        p2_presign_local1.k2_commit.clone(),
        &pubkey,
        &eph_party_one_first_message,
        &keypair_party2,
        &eph_party_one_first_message.public_share,
        &p2_presign_local1.k2_pair,
        &message,
        &y_pub,
    )
    .map_err(|_| String::from("party two Schnorr pre-sign second_message failed"))?;

    party_one::schnorr_sign::verify_commitments_and_dlog_proof(
        &p2_presign_msg1,
        &partial_sig.comm_witness,
    )
    .map_err(|_| String::from("party one Schnorr commitment verification failed"))?;
    let presign_elapsed = presign_start.elapsed();

    let final_sign_start = Instant::now();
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
    let final_sign_elapsed = final_sign_start.elapsed();
    let verify_start = Instant::now();
    let y_check = party_one::schnorr_sign::recover_witness(encrypted_sig.clone(), &signature);
    let verify_elapsed = verify_start.elapsed();
    let total_elapsed = total_start.elapsed();

    Ok(json!({
        "source": "protocol",
        "scheme": "Schnorr",
        "curve": "secp256k1",
        "message": message,
        "combined_pubkey_hex": point_hex(&pubkey, false),
        "key_share_payload": {
            "scheme": "Schnorr",
            "curve": "secp256k1",
            "party_one_public_share_hex": point_hex(&keypair_party1.public_share, true),
            "party_two_public_share_hex": point_hex(&party_two_private_share_gen.public_share, true),
            "combined_pubkey_hex": point_hex(&pubkey, false),
        },
        "pre_signature_payload": {
            "scheme": "Schnorr",
            "curve": "secp256k1",
            "message": message,
            "adaptor_signature": {
                "r_hex": point_hex(&encrypted_sig.r, false),
                "sd_prime_hex": bigint_hex(&encrypted_sig.sd_prime),
            },
            "partial_signature": {
                "s_hex": scalar_hex(&partial_sig.s),
                "k2_public_hex": point_hex(&partial_sig.comm_witness.public_share, true),
            },
            "public_nonce": {
                "party_one_r1_hex": point_hex(&r1.public_share, true),
                "party_two_k2_hex": point_hex(&p2_presign_local1.k2_pair.public_share, true),
            },
            "y_public_hex": point_hex(&y_pub, true),
            "combined_pubkey_hex": point_hex(&pubkey, false),
        },
        "final_signature": {
            "r_hex": point_hex(&signature.r, false),
            "s_hex": bigint_hex(&signature.s),
        },
        "verification": {
            "witness_recovered": y_check == y,
        },
        "computation_metrics": {
            "key_setup_ms": duration_ms(key_setup_elapsed),
            "presign_ms": duration_ms(presign_elapsed),
            "final_signature_ms": duration_ms(final_sign_elapsed),
            "verification_ms": duration_ms(verify_elapsed),
            "total_ms": duration_ms(total_elapsed),
        }
    }))
}

fn bigint_hex(value: &BigInt) -> String {
    format!("0x{}", hex::encode(BigInt::to_bytes(value)))
}

fn scalar_hex(value: &Scalar<Secp256k1>) -> String {
    bigint_hex(&value.to_bigint())
}

fn point_hex(point: &Point<Secp256k1>, compressed: bool) -> String {
    let encoded = point.to_bytes(compressed);
    format!("0x{}", hex::encode(encoded.as_ref()))
}

fn scalar_public_point(secret: &Scalar<Secp256k1>) -> Point<Secp256k1> {
    secret * Point::generator()
}

fn duration_ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}
