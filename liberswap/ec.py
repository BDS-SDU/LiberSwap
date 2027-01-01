"""secp256k1 Schnorr and adaptor-signature reference primitives.

The implementation follows the paper's notation:

- the shared Schnorr public key is the sum of the two public key shares;
- a pre-signature on statement ``Y`` is produced with challenge
  ``e = H(P, R + Y, m)`` and ``s_prime = k + e*x``;
- adapting with the witness ``y`` gives a standard signature whose public
  nonce is ``R + Y``;
- ``extract_witness`` recovers ``y`` from a pre-signature and an adapted
  signature.

This module is intentionally dependency free so the protocol flow can run in
any Python 3.8+ environment.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from typing import Iterable, Optional, Tuple


CURVE_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
CURVE_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
CURVE_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
POINT_AT_INFINITY: Optional[Tuple[int, int]] = None


class SchnorrVerificationError(ValueError):
    """Raised when a signature or pre-signature does not verify."""


@dataclass(frozen=True)
class SchnorrSignature:
    """A standard Schnorr signature."""

    r: bytes
    s: int

    def to_hex(self) -> str:
        return f"{self.r.hex()}:{self.s:064x}"


@dataclass(frozen=True)
class AdaptorPresignature:
    """A Schnorr adaptor pre-signature on statement ``Y``."""

    statement: bytes
    r: bytes
    s_prime: int


def int_to_bytes32(value: int) -> bytes:
    return int(value).to_bytes(32, byteorder="big", signed=False)


def bytes_to_int(value: bytes) -> int:
    return int.from_bytes(value, byteorder="big", signed=False)


def _point_neg(point: Optional[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
    if point is None:
        return None
    return (point[0], CURVE_P - point[1])


def point_add(
    point_a: Optional[Tuple[int, int]],
    point_b: Optional[Tuple[int, int]],
) -> Optional[Tuple[int, int]]:
    if point_a is None:
        return point_b
    if point_b is None:
        return point_a
    x1, y1 = point_a
    x2, y2 = point_b
    if x1 == x2 and (y1 + y2) % CURVE_P == 0:
        return None
    if point_a == point_b:
        slope = ((3 * x1 * x1) * pow(2 * y1, -1, CURVE_P)) % CURVE_P
    else:
        slope = ((y2 - y1) * pow(x2 - x1, -1, CURVE_P)) % CURVE_P
    x3 = (slope * slope - x1 - x2) % CURVE_P
    y3 = (slope * (x1 - x3) - y1) % CURVE_P
    return (x3, y3)


def point_multiply(scalar: int, point: Optional[Tuple[int, int]] = CURVE_G) -> Optional[Tuple[int, int]]:
    scalar %= CURVE_N
    result: Optional[Tuple[int, int]] = None
    addend: Optional[Tuple[int, int]] = point
    while scalar:
        if scalar & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        scalar >>= 1
    return result


def point_subtract(
    point_a: Optional[Tuple[int, int]],
    point_b: Optional[Tuple[int, int]],
) -> Optional[Tuple[int, int]]:
    return point_add(point_a, _point_neg(point_b))


def compress_point(point: Optional[Tuple[int, int]]) -> bytes:
    if point is None:
        raise ValueError("cannot compress the point at infinity")
    prefix = 0x02 if point[1] % 2 == 0 else 0x03
    return bytes([prefix]) + int_to_bytes32(point[0])


def decompress_point(encoded: bytes) -> Tuple[int, int]:
    if len(encoded) != 33:
        raise ValueError("compressed secp256k1 points are 33 bytes")
    prefix = encoded[0]
    if prefix not in (0x02, 0x03):
        raise ValueError("unsupported point prefix")
    x = bytes_to_int(encoded[1:])
    if x >= CURVE_P:
        raise ValueError("x coordinate outside the field")
    y_squared = (pow(x, 3, CURVE_P) + 7) % CURVE_P
    y = pow(y_squared, (CURVE_P + 1) // 4, CURVE_P)
    if (y * y) % CURVE_P != y_squared:
        raise ValueError("x does not correspond to a curve point")
    if (y & 1) != (prefix & 1):
        y = CURVE_P - y
    return (x, y)


def scalar_public_point(scalar: int) -> Tuple[int, int]:
    point = point_multiply(scalar % CURVE_N, CURVE_G)
    if point is None:
        raise ValueError("scalar generated the point at infinity")
    return point


def compressed_public_key(scalar: int) -> bytes:
    return compress_point(scalar_public_point(scalar))


def _challenge(public_key: bytes, r_point: bytes, message: bytes) -> int:
    tag = b"LiberSwap-Schnorr-v1"
    digest = hashlib.sha256(tag + public_key + r_point + message).digest()
    return bytes_to_int(digest) % CURVE_N


def generate_private_key(seed: Optional[bytes] = None, label: bytes = b"key") -> int:
    if seed is None:
        seed = secrets.token_bytes(32)
    value = bytes_to_int(hashlib.sha256(seed + label + b":private-key").digest())
    value = value % (CURVE_N - 1) + 1
    return value


def _nonce(
    secret_seed: bytes,
    message: bytes,
    label: bytes,
    index: int = 0,
) -> int:
    counter = 0
    while True:
        value = bytes_to_int(
            hashlib.sha256(
                secret_seed + message + label + index.to_bytes(4, "big") + counter.to_bytes(4, "big"),
            ).digest(),
        )
        candidate = value % CURVE_N
        if candidate:
            return candidate
        counter += 1


def schnorr_sign(
    message: bytes,
    private_key: int,
    seed: Optional[bytes] = None,
    label: bytes = b"sign",
) -> SchnorrSignature:
    public_key = compressed_public_key(private_key)
    nonce_seed = seed or secrets.token_bytes(32)
    k = _nonce(int_to_bytes32(private_key) + nonce_seed, message, label)
    r_point = point_multiply(k, CURVE_G)
    if r_point is None:
        raise RuntimeError("failed to generate nonce point")
    r = compress_point(r_point)
    e = _challenge(public_key, r, message)
    return SchnorrSignature(r=r, s=(k + e * private_key) % CURVE_N)


def schnorr_verify(
    public_key: bytes,
    message: bytes,
    signature: SchnorrSignature,
) -> bool:
    try:
        p = decompress_point(public_key)
        r_point = decompress_point(signature.r)
    except ValueError:
        return False
    if signature.s <= 0 or signature.s >= CURVE_N:
        return False
    e = _challenge(public_key, signature.r, message)
    left = point_multiply(signature.s, CURVE_G)
    right = point_add(r_point, point_multiply(e, p))
    return left == right


def _statement_point(witness_scalar: int) -> bytes:
    return compress_point(scalar_public_point(witness_scalar))


def two_party_adaptor_presign(
    message: bytes,
    share0: int,
    share1: int,
    witness_scalar: int,
    seed: Optional[bytes] = None,
    label: bytes = b"presign",
) -> AdaptorPresignature:
    """Reference abstraction for Gamma_AS: jointly pre-sign using both shares.

    The two shares are used only to form the full private key ``x0 + x1``. A
    production build must replace this helper with the interactive two-party
    adaptor protocol so that no party ever learns the full private key.
    """

    full_key = (share0 + share1) % CURVE_N
    public_key = compressed_public_key(full_key)
    statement = _statement_point(witness_scalar)
    nonce_seed = seed or secrets.token_bytes(32)
    k = _nonce(int_to_bytes32(full_key) + nonce_seed, message, label)
    nonce_point = point_multiply(k, CURVE_G)
    if nonce_point is None:
        raise RuntimeError("failed to generate nonce point")
    statement_point = decompress_point(statement)
    r_combined = point_add(nonce_point, statement_point)
    if r_combined is None:
        raise RuntimeError("invalid combined nonce")
    r = compress_point(r_combined)
    e = _challenge(public_key, r, message)
    return AdaptorPresignature(
        statement=statement,
        r=r,
        s_prime=(k + e * full_key) % CURVE_N,
    )


def verify_presignature(
    public_key: bytes,
    message: bytes,
    presignature: AdaptorPresignature,
) -> bool:
    try:
        p = decompress_point(public_key)
        y_point = decompress_point(presignature.statement)
        r_combined = decompress_point(presignature.r)
    except ValueError:
        return False
    if presignature.s_prime <= 0 or presignature.s_prime >= CURVE_N:
        return False
    e = _challenge(public_key, presignature.r, message)
    left = point_add(point_multiply(presignature.s_prime, CURVE_G), y_point)
    right = point_add(r_combined, point_multiply(e, p))
    return left == right


def adapt_presignature(
    presignature: AdaptorPresignature,
    witness: int,
) -> SchnorrSignature:
    witness %= CURVE_N
    if point_multiply(witness, CURVE_G) != decompress_point(presignature.statement):
        raise ValueError("witness does not match the pre-signature statement")
    return SchnorrSignature(
        r=presignature.r,
        s=(presignature.s_prime + witness) % CURVE_N,
    )


def extract_witness(
    presignature: AdaptorPresignature,
    signature: SchnorrSignature,
) -> int:
    if signature.r != presignature.r:
        raise ValueError("signature nonce does not match the pre-signature")
    witness = (signature.s - presignature.s_prime) % CURVE_N
    if point_multiply(witness, CURVE_G) != decompress_point(presignature.statement):
        raise SchnorrVerificationError("witness extraction failed")
    return witness


def combine_statements(first: bytes, second: bytes) -> bytes:
    combined = point_add(decompress_point(first), decompress_point(second))
    if combined is None:
        raise ValueError("statements sum to the point at infinity")
    return compress_point(combined)


def add_witnesses(*witnesses: int) -> int:
    return sum(witnesses) % CURVE_N


def pubkey_hex(scalar: int) -> str:
    return compressed_public_key(scalar).hex()


def hex_to_pubkey(value: str) -> bytes:
    encoded = bytes.fromhex(value)
    if len(encoded) != 33:
        raise ValueError("public keys must be 33 compressed bytes")
    return encoded
