"""Exercise a disposable Pebble with PEBBLE_VA_ALWAYS_VALID=1, separately from PQC."""

import base64
import json
import ssl
import sys
import time
import urllib.request
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID

if not __debug__:
    raise RuntimeError("Pebble control requires Python assertions")


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def compact(value):
    return json.dumps(value, separators=(",", ":")).encode()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Transport:
    def __init__(self, base):
        target = urlsplit(base)
        if (
            target.scheme != "https"
            or target.hostname not in {"localhost", "127.0.0.1", "::1"}
            or target.username is not None
            or target.password is not None
            or target.fragment
        ):
            raise ValueError("Pebble control requires a loopback HTTPS endpoint")
        self.origin = (target.scheme, target.hostname, target.port or 443)
        context = ssl._create_unverified_context()  # disposable loopback Pebble only
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=context),
            NoRedirect(),
        )

    def request(self, url, data=None, method=None):
        target = urlsplit(url)
        if (target.scheme, target.hostname, target.port or 443) != self.origin or (
            target.username is not None
            or target.password is not None
            or target.fragment
        ):
            raise ValueError("Pebble URL must use the configured loopback HTTPS origin")
        req = urllib.request.Request(url, data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", "application/jose+json")
        with self.opener.open(req, timeout=5) as response:
            return response.headers, response.read()


def main(base):
    request = Transport(base).request
    _, raw = request(base + "/dir")
    directory = json.loads(raw)
    key = ec.generate_private_key(ec.SECP256R1())
    public = key.public_key().public_numbers()
    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "x": b64(public.x.to_bytes(32, "big")),
        "y": b64(public.y.to_bytes(32, "big")),
    }
    account = None

    def post(url, payload):
        nonce_headers, _ = request(directory["newNonce"], method="HEAD")
        protected = {"alg": "ES256", "nonce": nonce_headers["Replay-Nonce"], "url": url}
        protected["jwk" if account is None else "kid"] = (
            jwk if account is None else account
        )
        encoded_header = b64(compact(protected))
        encoded_payload = "" if payload is None else b64(compact(payload))
        signed = (encoded_header + "." + encoded_payload).encode()
        r, s = decode_dss_signature(key.sign(signed, ec.ECDSA(hashes.SHA256())))
        jws = {
            "protected": encoded_header,
            "payload": encoded_payload,
            "signature": b64(r.to_bytes(32, "big") + s.to_bytes(32, "big")),
        }
        return request(url, compact(jws))

    headers, raw = post(directory["newAccount"], {"termsOfServiceAgreed": True})
    account = headers["Location"]
    assert json.loads(raw)["status"] == "valid"
    headers, raw = post(
        directory["newOrder"],
        {"identifiers": [{"type": "dns", "value": "fixture.example"}]},
    )
    order_url = headers["Location"]
    order = json.loads(raw)
    assert len(order["authorizations"]) == 1
    _, raw = post(order["authorizations"][0], None)
    auth = json.loads(raw)
    challenge = next(ch for ch in auth["challenges"] if ch["type"] == "http-01")
    post(challenge["url"], {})
    for _ in range(100):
        _, raw = post(order_url, None)
        order = json.loads(raw)
        if order["status"] == "ready":
            break
        assert order["status"] == "pending", order
        time.sleep(0.1)
    else:
        raise AssertionError("Pebble order did not become ready")
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fixture.example")])
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("fixture.example")]),
            critical=False,
        )
        .sign(leaf_key, hashes.SHA256())
    )
    post(order["finalize"], {"csr": b64(csr.public_bytes(serialization.Encoding.DER))})
    for _ in range(100):
        _, raw = post(order_url, None)
        order = json.loads(raw)
        if order["status"] == "valid":
            break
        assert order["status"] == "processing", order
        time.sleep(0.1)
    else:
        raise AssertionError("Pebble order did not become valid")
    _, chain = post(order["certificate"], None)
    certs = x509.load_pem_x509_certificates(chain)
    assert len(certs) >= 2
    assert (
        certs[0].public_key().public_numbers() == leaf_key.public_key().public_numbers()
    )
    assert certs[0].extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value.get_values_for_type(x509.DNSName) == ["fixture.example"]
    certs[0].verify_directly_issued_by(certs[1])
    print(
        "PASS Pebble classical EC account, one order, challenge accepted "
        "by test policy, CSR-bound signed certificate"
    )


if __name__ == "__main__":
    main(sys.argv[1])
