"""Verify module PKCS#10 bytes independently, then submit to the fixture CA."""

import base64
import importlib.util
import ipaddress
import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import HTTPServer
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "fixture", Path(__file__).with_name("acme-fixture.py")
)
if spec is None or spec.loader is None:
    raise ImportError("cannot load the PQC ACME fixture")
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)

# RFC 9881 §§2–4 (ML-DSA-65, 2.16.840.1.101.3.4.3.18) and RFC 2986 §4.
MLDSA65 = bytes.fromhex("608648016503040312")
EXTENSION_REQUEST = bytes.fromhex("2a864886f70d01090e")
SUBJECT_ALT_NAME = bytes.fromhex("551d11")


def field(der, tag):
    """Return original TLV, value and remainder, with canonical DER lengths."""
    assert len(der) >= 2 and der[0] == tag, f"wrong tag, expected {tag:#x}"
    value_length = der[1]
    start = 2
    if value_length >= 128:
        width = value_length & 127
        start += width
        assert 0 < width <= 4 and len(der) >= start and der[2] != 0, "DER length"
        value_length = int.from_bytes(der[2:start], "big")
        assert value_length >= 128, "non-minimal DER long length"
    end = start + value_length
    assert end <= len(der), "truncated DER"
    return der[:end], der[start:end], der[end:]


def only(der, tag):
    _, value, remaining = field(der, tag)
    assert not remaining, f"trailing DER after {tag:#x}"
    return value


def parse(csr, san_tag, san):
    info, info_body, rest = field(only(csr, 0x30), 0x30)
    _, algorithm, sig_der = field(rest, 0x30)
    assert only(algorithm, 0x06) == MLDSA65, "signature OID must be ML-DSA-65"
    signature = only(sig_der, 0x03)
    assert len(signature) == 3310 and signature[0] == 0, "raw ML-DSA-65 signature"

    _, version, rest = field(info_body, 0x02)
    _, name, rest = field(rest, 0x30)
    assert version == b"\0" and not name, "PKCS#10 v1 with empty subject"
    pubkey, spki, attributes = field(rest, 0x30)
    _, algorithm, key_der = field(spki, 0x30)
    assert only(algorithm, 0x06) == MLDSA65, "public key OID must be ML-DSA-65"
    key = only(key_der, 0x03)
    assert len(key) == 1953 and key[0] == 0, "raw ML-DSA-65 public key"

    attribute = only(only(attributes, 0xA0), 0x30)
    _, attribute_oid, exts = field(attribute, 0x06)
    assert attribute_oid == EXTENSION_REQUEST, "expected extensionRequest"
    extension = only(only(only(exts, 0x31), 0x30), 0x30)
    _, extension_oid, rest = field(extension, 0x06)
    _, critical, san_bytes = field(rest, 0x01)
    assert extension_oid == SUBJECT_ALT_NAME and critical == b"\xff", "critical SAN"
    names = only(only(san_bytes, 0x04), 0x30)
    assert only(names, san_tag) == san, "expected exact SAN encoding"
    return info, pubkey, signature[1:]


def module_csr(probe, domain):
    return subprocess.run(
        [probe, domain], check=True, capture_output=True, timeout=30
    ).stdout


def verify_signature(path, info, public, signature):
    (path / "request-info.der").write_bytes(info)
    (path / "public-key.der").write_bytes(public)
    (path / "signature.bin").write_bytes(signature)
    fixture.openssl(
        "pkeyutl",
        "-verify",
        "-rawin",
        "-pubin",
        "-inkey",
        path / "public-key.der",
        "-keyform",
        "DER",
        "-in",
        path / "request-info.der",
        "-sigfile",
        path / "signature.bin",
    )


def reject_signature(path, info, public, signature):
    try:
        verify_signature(path, info, public, signature)
    except subprocess.CalledProcessError as error:
        assert b"Signature Verification Failure" in error.stdout
    else:
        raise AssertionError("independent oracle accepted an invalid signature")


def finalize(client, csr):
    return client.request("/finalize", {"csr": base64.b64encode(csr).decode("ascii")})


def check_order(client, ca, probe, domain, verify_name, controls):
    try:
        packed = ipaddress.ip_address(domain).packed
        tag, expected, verify = 0x87, packed, "-verify_ip"
    except ValueError:
        tag, expected, verify = 0x82, domain.encode("ascii"), "-verify_hostname"

    assert (
        client.request("/order", {"profile": fixture.PROFILE, "key_type": "ML-DSA-65"})[
            0
        ]
        == 201
    )
    csr = module_csr(probe, domain)
    info, public, signature = parse(csr, tag, expected)
    verify_signature(ca.path, info, public, signature)

    if controls:
        _, wrong_key, wrong_signature = parse(module_csr(probe, domain), tag, expected)
        assert wrong_key != public, "two module generations returned the same key"
        reject_signature(ca.path, info, wrong_key, signature)
        assert finalize(client, csr[: -len(signature)] + wrong_signature)[0] == 400
        corrupt = signature[:-1] + bytes([signature[-1] ^ 1])
        reject_signature(ca.path, info, public, corrupt)
        assert finalize(client, csr[:-1] + corrupt[-1:])[0] == 400

        # Replace each AlgorithmIdentifier OID separately without changing DER
        # lengths, the public key bytes or the signature bytes.
        wrong_oid = MLDSA65[:-1] + b"\x11"
        for offset, label in (
            (
                csr.index(info) + info.index(public) + public.index(MLDSA65),
                "public key",
            ),
            (csr.index(MLDSA65, csr.index(info) + len(info)), "signature"),
        ):
            altered = csr[:offset] + wrong_oid + csr[offset + len(MLDSA65) :]
            try:
                parse(altered, tag, expected)
            except AssertionError as error:
                assert str(error) == f"{label} OID must be ML-DSA-65"
            else:
                raise AssertionError(f"independent oracle accepted wrong {label} OID")
            assert finalize(client, altered)[0] == 400
        assert ca.order["certificate"] is None, "invalid CSR led to issuance"
        print("PASS wrong signer, corrupt signature and both wrong OIDs rejected")

    status, _, reply = finalize(client, csr)
    assert status == 200 and json.loads(reply)["status"] == "valid", (
        "test CA did not accept the independently verified module CSR"
    )
    status, _, certificate = client.request(json.loads(reply)["certificate"])
    assert status == 200
    leaf = ca.path / "download.pem"
    leaf.write_bytes(certificate)
    cert_public = fixture.openssl("x509", "-in", leaf, "-noout", "-pubkey")
    assert (
        fixture.openssl("pkey", "-pubin", "-outform", "DER", input_bytes=cert_public)
        == public
    )
    assert b"X509v3 Subject Alternative Name: critical" in fixture.openssl(
        "x509", "-in", leaf, "-noout", "-ext", "subjectAltName"
    )
    fixture.openssl(
        "verify",
        "-attime",
        str(fixture.CLOCK),
        "-CAfile",
        ca.path / "ca.pem",
        "-no-CApath",
        "-no-CAstore",
        verify,
        verify_name,
        leaf,
    )


def run(probe):
    with (
        tempfile.TemporaryDirectory(
            prefix="pqc-module-acme-", dir=os.environ.get("PQC_TMPDIR")
        ) as tmp,
        HTTPServer(("127.0.0.1", 0), fixture.Handler) as server,
    ):
        ca = fixture.Authority(tmp)
        server.authority = ca
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            client = fixture.Client(f"http://127.0.0.1:{server.server_port}")
            limit = ".".join(["a" * 63] * 3 + ["b" * 61])
            assert len(limit) == 253, "fixture DNS length"
            for index, (domain, name) in enumerate(
                (
                    ("fixture.example", "fixture.example"),
                    ("*.fixture.example", "www.fixture.example"),
                    ("192.0.2.10", "192.0.2.10"),
                    ("2001:db8::10", "2001:db8::10"),
                    (limit, limit),
                )
            ):
                check_order(client, ca, probe, domain, name, index == 0)
            assert ca.orders == 5
            print(
                "PASS module ML-DSA-65 DER, issuance, DNS, wildcard, IPv4, "
                "IPv6 and 253-byte SAN"
            )
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    run(Path(sys.argv[1]).absolute())
