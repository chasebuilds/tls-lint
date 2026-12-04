from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from gen import tamper_signature
from tls_lint.verify import rsa_pkcs1v15_verify, verify_signature
from tls_lint.x509 import parse_certificate


def test_rsa_pkcs1v15_by_hand(factory):
    key = factory.key("rsa")
    nums = key.public_key().public_numbers()
    msg = b"tls-lint"
    for name, h in (("sha256", hashes.SHA256()), ("sha384", hashes.SHA384()), ("sha1", hashes.SHA1())):
        sig = key.sign(msg, padding.PKCS1v15(), h)
        assert rsa_pkcs1v15_verify(nums.n, nums.e, sig, msg, name)
        assert not rsa_pkcs1v15_verify(nums.n, nums.e, sig, msg + b"!", name)
    sig = key.sign(msg, padding.PKCS1v15(), hashes.SHA256())
    assert not rsa_pkcs1v15_verify(nums.n, nums.e, sig, msg, "sha384")  # DigestInfo OID mismatch
    assert not rsa_pkcs1v15_verify(nums.n, nums.e, sig[:-1], msg, "sha256")
    assert not rsa_pkcs1v15_verify(nums.n, nums.e, b"\xff" * len(sig), msg, "sha256")
    assert not rsa_pkcs1v15_verify(nums.n, nums.e, b"\x00" * len(sig), msg, "sha256")


def test_certificate_signatures(factory):
    inter = parse_certificate(factory.inter.der)
    root = parse_certificate(factory.root.der)
    leaf_der = factory.leaf().der
    assert verify_signature(parse_certificate(leaf_der), inter) is True
    assert verify_signature(parse_certificate(tamper_signature(leaf_der)), inter) is False
    assert verify_signature(inter, root) is True
    assert verify_signature(root, root) is True
    assert verify_signature(parse_certificate(leaf_der), root) is False


def test_ecdsa_and_ed25519_use_optional_backend(factory):
    ca = factory.make_ca("EC CA", factory.root, "ec384", 0)
    leaf = factory.leaf(key="ec256", issuer=ca)
    assert verify_signature(parse_certificate(leaf.der), parse_certificate(ca.der)) is True
    ss = factory.leaf(key="ed25519", self_signed=True)
    c = parse_certificate(ss.der)
    assert verify_signature(c, c) is True
    assert verify_signature(parse_certificate(factory.leaf(pss=True).der), parse_certificate(factory.inter.der)) is None
