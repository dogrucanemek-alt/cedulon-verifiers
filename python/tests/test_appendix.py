"""The draft's Test Vectors appendix: RFC 8032 Section 7.1 TEST 1 key, receipt and manifest COSE_Sign1."""

import hashlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cedulon_verify import verify_receipt
from cedulon_verify.cbor import Refusal, decode
from cedulon_verify.cose import CTY_MANIFEST, object_hash, parse_sign1, verify_sign1

SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
PUBLIC = Ed25519PrivateKey.from_private_bytes(SEED).public_key()
PIN = PUBLIC.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()

RECEIPT_HEX = "".join(
    """
845830a301320378206170706c69636174696f6e2f636564756c6f6e2d
726563656970742b63626f72044806e3fd8fda29bb60a058bbac3a0001
11706770617965722d313a000111716770617965652d313a0001117261
313a00011173635553443a000111747840666361343134326461386164
323431643234393238323237383933383934663462353336356566623734
366134353239666539646630313139643130646132633a00011175f63a
00011176f53a00011177f63a000111781b0000018bcfe568003a000111
79706e3130303030303030303030303030303a0001117af63a0001117b
6761626f7274656458400a24269b7521d409ebe462db297c3aa25b23d6
c697aa4a864b1b3a3edb5b30537b34b048a797073eaee41af371effb68
ecbb47b80e62d7e775e8cae5b066c30c
""".split()
)

MANIFEST_HEX = "".join(
    """
845831a301320378216170706c69636174696f6e2f636564756c6f6e2d
6d616e69666573742b63626f72044806e3fd8fda29bb60a05889a73a00
0112386d666978747572652d676f6f64733a0001123961313a0001123a
635553443a0001123b7840653362306334343239386663316331343961
666266346338393936666239323432376165343165343634396239333
463613439353939316237383532623835353a0001123c646e6f6e653a
0001123d1b0000018bcfe568003a0001123ef65840599b5b1cc7bfd3fe
8b8e65cdd876652aeca13660e6bdccc93afe12188a295b20fdfe8e6e48
ae447dc74ccb0f13383f0f43f0f67f288d61a6395e95e2038e320d
""".split()
)

CLAIMS = {
    "payer": "payer-1",
    "payee": "payee-1",
    "amount": "1",
    "currency": "USD",
    "policyHash": hashlib.sha256(b"cedulon/appendix-policy").hexdigest(),
    "manifestHash": None,
    "noManifest": True,
    "x402PaymentRef": None,
    "timestampMs": 1700000000000,
    "nonce": "n100000000000000",
    "prevReceiptHash": None,
    "outcome": "aborted",
}


def presented(**over):
    base = {"claims": dict(CLAIMS), "signature": "", "publicKeyPem": PIN, "encoding": "cose", "coseHex": RECEIPT_HEX}
    base.update(over)
    return base


def test_policy_hash_is_the_stated_digest():
    assert CLAIMS["policyHash"] == "fca4142da8ad241d24928227893894f4b5365efb746a4529fe9df0119d10da2c"


def test_appendix_receipt_verifies_with_the_stated_claims():
    result = verify_receipt(presented(), PIN)
    assert result.ok, result.reason
    assert result.claims == CLAIMS
    assert result.receipt_hash == object_hash(bytes.fromhex(RECEIPT_HEX))


def test_appendix_manifest_signature_verifies():
    msg = parse_sign1(bytes.fromhex(MANIFEST_HEX))
    assert verify_sign1(msg, PIN, CTY_MANIFEST)


def test_presented_claims_must_equal_the_signed_ones():
    changed = dict(CLAIMS, amount="2")
    assert verify_receipt(presented(claims=changed), PIN).reason == "claims-differ"


def test_encoding_must_be_cose():
    assert verify_receipt(presented(encoding="json"), PIN).reason == "receipt-not-cose"


def test_hex_spellings_are_refused_by_name():
    assert verify_receipt(presented(coseHex=RECEIPT_HEX.upper()), PIN).reason == "hex-not-lowercase"
    assert verify_receipt(presented(coseHex=RECEIPT_HEX + "0"), PIN).reason == "hex-odd"
    assert verify_receipt(presented(coseHex=RECEIPT_HEX + "zz"), PIN).reason == "hex-not-hex"


def test_another_key_does_not_verify():
    other = Ed25519PrivateKey.generate().public_key()
    pem = other.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    assert verify_receipt(presented(), pem).reason == "signature"


def test_tagged_cose_is_not_the_profile():
    tagged = "d2" + RECEIPT_HEX
    assert verify_receipt(presented(coseHex=tagged), PIN).reason == "cbor-unsupported"


def test_one_flipped_signature_bit_does_not_verify():
    flipped = RECEIPT_HEX[:-2] + format(int(RECEIPT_HEX[-2:], 16) ^ 1, "02x")
    assert verify_receipt(presented(coseHex=flipped), PIN).reason == "signature"


def test_decoder_refusals():
    cases = {
        "1817": "cbor-non-deterministic",  # 23 in two bytes
        "a20101 0101": "cbor-duplicate-key",
        "a2020101 01": "cbor-non-deterministic",  # keys out of order
        "f97e00": "cbor-unsupported",  # half float
        "5f": "cbor-indefinite",
        "8201": "cbor-eof",
        "0101": "cbor-trailing",
        "62c328": "cbor-invalid-text",
        "1b0020000000000000": "cbor-too-large",  # 2^53
    }
    for text, name in cases.items():
        raw = bytes.fromhex(text.replace(" ", ""))
        try:
            decode(raw)
        except Refusal as refusal:
            assert refusal.name == name, (text, refusal.name)
        else:
            raise AssertionError(f"{text} decoded")
