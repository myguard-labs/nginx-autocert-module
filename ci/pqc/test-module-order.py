"""Exercise the module's actual account JWS, newOrder and finalize on loopback."""

import argparse
import base64
import hashlib
import itertools
import json
import os
import re
import ssl
import stat
import subprocess
import tempfile
import threading
import time
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

NAME = "order.example.test"
OTHER = "other.example.test"
PQ = "test-mldsa65"
DESCRIPTION = "data:text/plain,Fixture%20ML-DSA-65"
CLASSIC = "test-classic"
BAD_NONCE = {"type": "urn:ietf:params:acme:error:badNonce"}
BAD_PROFILE = {"type": "urn:ietf:params:acme:error:invalidProfile"}
ORDER_NOT_READY = {"type": "urn:ietf:params:acme:error:orderNotReady"}
# PQ certificate downloads the module must reject, with the logged reason.
PQ_REJECTED = {
    "pq-truncated": "downloaded chain has a malformed certificate",
    "pq-oversized": "too large",
    "pq-san-mismatch": f'downloaded leaf does not cover "{NAME}"',
    "pq-key-mismatch": "downloaded leaf does not match the order key",
    "pq-expired": "is not currently valid",
    "pq-anchor-mismatch": "does not verify against",
    # A valid PQ order needs exactly one certificate URL.
    "pq-cert-missing": "order did not become valid",
    "pq-cert-duplicate": "order did not become valid",
}
# PQC-08b alternates: polls per alternate, which validate, and log counts.
ALT_EXPECT = {
    "pq-alt-valid": {
        "polls": {1: 2, 2: 1},
        "valid": {1, 2},
        "gaps": {1: 2},
        "logs": {"settled, 2 of 2 valid": 1},
    },
    "pq-alt-classical": {
        "valid": {1},
        "gaps": {1: 2},
        "logs": {"settled, 1 of 1 valid": 1},
    },
    "pq-alt-refused": {
        "polls": {},
        "valid": set(),
        "logs": {
            "is not an https URL in the CA directory origin": 4,
            "malformed Link header": 1,
            "alternates for": 0,
        },
    },
    "pq-alt-limit": {
        "polls": {1: 1, 2: 1},
        "valid": {1, 2},
        "logs": {
            "exceeds the limit of 2 alternates": 2,
            "has a fragment or dot segment": 4,
            "settled, 2 of 2 valid": 1,
        },
    },
    "pq-alt-bad-retry": {
        "polls": {1: 1, 2: 1},
        "valid": set(),
        "logs": {
            "sent an invalid Retry-After; quarantined": 2,
            "settled, 0 of 2 valid": 1,
        },
    },
    "pq-alt-bad-chain": {
        "polls": {1: 1, 2: 1},
        "valid": set(),
        "logs": {
            "is not usable; quarantined": 1,
            "answered 404; quarantined": 1,
            f'downloaded leaf does not cover "{NAME}"': 1,
            "settled, 0 of 2 valid": 1,
        },
    },
    "pq-alt-escaped": {
        "polls": {1: 1, 2: 1},
        "valid": {1, 2},
        "logs": {"settled, 2 of 2 valid": 1, "exceeds the limit": 0},
    },
    "pq-alt-anchor": {
        "polls": {1: 1, 2: 1},
        "valid": {1, 2},
        "logs": {"settled, 2 of 2 valid": 1, "exceeds the limit": 0},
    },
    "pq-alt-nomem": {
        "polls": {},
        "valid": set(),
        "logs": {
            "could not collect PQ alternates": 1,
            "keeping the standalone candidate": 1,
            "settled": 0,
        },
    },
    "pq-alt-query": {
        "polls": {1: 1, 2: 1},
        "valid": {1, 2},
        "logs": {
            "has an invalid percent escape": 2,
            "is not an https URL in the CA directory origin": 0,
            "has a fragment or dot segment": 0,
            "settled, 2 of 2 valid": 1,
            "exceeds the limit": 0,
        },
    },
    "pq-alt-date": {
        "polls": {1: 4, 2: 1},
        "valid": {1},
        "logs": {
            "sent an invalid Retry-After; quarantined": 1,
            "settled, 1 of 2 valid": 1,
        },
        # Each HTTP-date is two or three seconds away when it is received,
        # beyond the one-second floor between polls.
        "gaps": {1: 2},
    },
    "pq-alt-rate-limit": {
        "valid": {2},
        "logs": {
            "answered 429; quarantined": 1,
            "re-polling": 0,
            "settled, 1 of 2 valid": 1,
        },
    },
    "pq-alt-exhausted": {
        "polls": {1: 6, 2: 2},
        "valid": set(),
        "gaps": {1: 1, 2: 5},
        "logs": {
            "not ready after 6 polls; abandoned": 1,
            "asks to wait longer than 3600 s; abandoned": 1,
            "settled, 0 of 2 valid": 1,
        },
    },
}
# ecdsa-with-SHA256 and the MTC proof OID 1.3.6.1.5.5.7.6.67 share a length.
ECDSA_SHA256_OID = bytes.fromhex("06082a8648ce3d040302")
MTC_PROOF_OID = bytes.fromhex("06082b06010505070643")
# The same proof under the experimental arc, 1.3.6.1.4.1.44363.47.0, which
# the pinned backend also accepts and a backend without MTC support has no
# name for.
MTC_PROOF_EXP_OID = bytes.fromhex("060a2b0601040182da4b2f00")
# Experimental PLANTS arcs of the pinned MTC backend: the trust anchor ID name
# attribute and the critical MTC CA extension of an anchor certificate.
MTC_TAID_ATTR = "1.3.6.1.4.1.44363.47.3"
MTC_CA_EXT = "1.3.6.1.4.1.44363.47.4"
# The same extension under its id-pe OID, which the pinned backend also accepts.
MTC_CA_EXT_ID_PE = "1.3.6.1.5.5.7.1.38"
MTC_CA_ID = "32473.1"
MTC_OTHER_CA_ID = "32473.2"
MTC_LOG = 1
MTC_MIN_SERIAL = 1 << 48
# Real MTC orders: None = accepted by a verifying backend, else its rejection.
MTC_EXPECT = {
    "pq-mtc-good": None,
    "pq-mtc-good-issuance": None,
    "pq-mtc-good-id-pe": None,
    "pq-mtc-good-exp-oid": None,
    "pq-mtc-good-second-ca": None,
    "pq-mtc-corrupt": "Merkle Tree Certificate subtree is not trusted",
    "pq-mtc-wrong-ca": "No trusted Merkle Tree Certificate CA for the issuer",
    "pq-mtc-serial-range": "Merkle Tree Certificate serial number is revoked",
    "pq-mtc-no-anchor": "carries an MTC proof that",
    "pq-mtc-anchor-fifo": 'mtc-ca.pem" is not a regular file',
    "pq-mtc-anchor-junk": 'mtc-ca.pem" block 1 is not an MTC CA certificate',
}
# autocert_pqc_mtc_ca load failures and their notes. {path} is the anchor.
MTC_CONFIG = {
    "mtc-ca-without-profile": "autocert_pqc_mtc_ca requires autocert_pqc_profile",
    "mtc-ca-unreadable": 'autocert: cannot read the MTC CA anchor "{path}"',
    "mtc-ca-malformed": 'MTC CA anchor "{path}" has a malformed PEM block',
    "mtc-ca-directory": 'MTC CA anchor "{path}" is not a regular file',
    "mtc-ca-fifo": 'MTC CA anchor "{path}" is not a regular file',
    "mtc-ca-not-mtc": 'MTC CA anchor "{path}" block 2 is not an MTC CA certificate',
    "mtc-ca-reserved": (
        '"landmarks={path}" is reserved for landmark-relative MTC proofs, '
        "not supported yet"
    ),
    "mtc-ca-bad-id": 'MTC CA anchor "{path}" holds no valid MTC CA certificate',
    "mtc-ca-read-error": (
        'autocert: cannot read the MTC CA anchor "{path}" (5: Input/output error)'
    ),
    "mtc-ca-grown": 'MTC CA anchor "{path}" grew while it was read',
    "mtc-ca-oversized": 'MTC CA anchor "{path}" is too large',
}
# Only a backend with the MTC API parses the CA ID; others check the shape.
MTC_CONFIG_SHAPE_ONLY = {"mtc-ca-bad-id"}
MALFORMED = {
    "bad-percent": "data:,bad%2Q",
    "short-percent": "data:,short%2",
    "bad-byte": "https://description.example.test/<raw>",
    "bad-fragment": "data:,double#one#two",
    "bad-port": "https://description.example.test:abc/profile",
    "bad-non-http-port": "ftp://description.example.test:abc/profile",
    "bad-empty-http": "https:///profile",
    "bad-userinfo": "https://user@@description.example.test/profile",
    "bad-ipv6": "https://[2001:db8:::1]/profile",
}


def b64(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def der_int(raw):
    value = raw.lstrip(b"\0") or b"\0"
    if value[0] & 128:
        value = b"\0" + value
    return bytes((2, len(value))) + value


def pem_der(pem):
    body = re.search(
        rb"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", pem, re.DOTALL
    )
    assert body, pem
    return base64.b64decode(body.group(1))


def der_pem(der):
    lines = base64.encodebytes(der).replace(b"\n", b"")
    lines = b"\n".join(lines[i : i + 64] for i in range(0, len(lines), 64))
    return b"-----BEGIN CERTIFICATE-----\n" + lines + b"\n-----END CERTIFICATE-----\n"


def der_tlv(tag, body):
    size = len(body)
    if size < 128:
        return bytes((tag, size)) + body
    raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes((tag, 128 | len(raw))) + raw + body


def der_seq(*parts):
    return der_tlv(0x30, b"".join(parts))


def der_arcs(arcs):
    """Base-128 arcs: the content octets of a RELATIVE-OID."""
    out = bytearray()
    for arc in arcs:
        chunk = [arc & 127]
        while arc > 127:
            arc >>= 7
            chunk.append(128 | (arc & 127))
        out += bytes(reversed(chunk))
    return bytes(out)


def der_oid(dotted):
    arcs = [int(arc) for arc in dotted.split(".")]
    return der_tlv(6, der_arcs([arcs[0] * 40 + arcs[1], *arcs[2:]]))


def der_uint(value):
    return der_int(value.to_bytes(9, "big"))


def der_items(data):
    """Split concatenated DER elements into (tag, element, content)."""
    items = []
    while data:
        size, start = data[1], 2
        if size & 128:
            start = 2 + (size & 127)
            size = int.from_bytes(data[2:start], "big")
        items.append((data[0], data[: start + size], data[start : start + size]))
        data = data[start + size :]
    return items


def der_validity():
    now = time.time()
    return der_seq(
        *(
            der_tlv(0x17, time.strftime("%y%m%d%H%M%SZ", time.gmtime(when)).encode())
            for when in (now - 3600, now + 2 * 86400)
        )
    )


def u(size, value):
    return value.to_bytes(size, "big")


class MTCIssuer:
    """A test MTC CA: an Ed25519 CA cosigner over the subtree [0, 2) of log 1.

    The certificate is entry 0 and a fixed hash is entry 1. Encodings follow
    the pinned backend (crypto/mtc/mtc_verify.c, mtc_ca_cert.c, mtc_cert.c).
    """

    def __init__(self, path):
        self.path = path
        self.key = path / "mtc-cosigner.key"
        openssl("genpkey", "-algorithm", "ED25519", "-out", self.key)
        self.spki, _ = openssl("pkey", "-in", self.key, "-pubout", "-outform", "DER")

    def sign(self, message):
        data = self.path / "mtc-message.bin"
        data.write_bytes(message)
        signature, _ = openssl(
            "pkeyutl", "-sign", "-rawin", "-inkey", self.key, "-in", data
        )
        return signature

    @staticmethod
    def name(ident):
        attr = der_seq(der_oid(MTC_TAID_ATTR), der_tlv(13, ident))
        return der_seq(der_tlv(0x31, attr))

    @staticmethod
    def ident(ca_id):
        return der_arcs(int(arc) for arc in ca_id.split("."))

    def anchor(
        self, ca_id=MTC_CA_ID, low=MTC_MIN_SERIAL, high=None, ident=None, ext=MTC_CA_EXT
    ):
        """An MTC CA certificate (signed, although verifiers never check it)."""
        name = self.name(ident or self.ident(ca_id))
        ed25519 = der_seq(der_oid("1.3.101.112"))
        params = der_seq(
            der_seq(MTC_PROOF_OID),
            der_uint(low),
            der_uint(high or MTC_MIN_SERIAL + (1 << 20)),
        )
        extension = der_seq(der_oid(ext), der_tlv(1, b"\xff"), der_tlv(4, params))
        tbs = der_seq(
            der_tlv(0xA0, der_uint(2)),
            der_uint(1),
            ed25519,
            name,
            der_validity(),
            name,
            self.spki,
            der_tlv(0xA3, der_seq(extension)),
        )
        return der_pem(der_seq(tbs, ed25519, der_tlv(3, b"\0" + self.sign(tbs))))

    def leaf(
        self,
        csr,
        issuer=MTC_CA_ID,
        cosigner=MTC_CA_ID,
        corrupt=False,
        proof_oid=MTC_PROOF_OID,
    ):
        """The MTC for the request's key and extensions, proved by cosigner."""
        request = der_items(der_items(der_items(csr)[0][2])[0][2])
        subject, spki = request[1][1], request[2][1]
        extensions = b""
        for _, _, content in der_items(request[3][2]):
            oid, values = der_items(content)
            if oid[1] == der_oid("1.2.840.113549.1.9.14"):
                extensions = der_tlv(0xA3, values[2])
        assert extensions, "request carries no extensionRequest"
        algorithm = der_seq(proof_oid)
        tbs = der_seq(
            der_tlv(0xA0, der_uint(2)),
            der_uint(MTC_LOG << 48),
            algorithm,
            self.name(self.ident(issuer)),
            der_validity(),
            subject,
            spki,
            extensions,
        )
        fields = [item[1] for item in der_items(der_items(tbs)[0][2])]
        version, _, _, name, validity, subject, spki, rest = fields
        spki_alg = der_items(der_items(spki)[0][2])[0][1]
        # entry_hash = H(0x00 | u16 extensions (none) | 00 01 | tbs fields).
        entry = hashlib.sha256(
            b"\0"
            + u(2, 0)
            + b"\0\1"
            + version
            + name
            + validity
            + subject
            + spki_alg
            + b"\x04\x20"
            + hashlib.sha256(spki).digest()
            + rest
        ).digest()
        sibling = hashlib.sha256(b"\0unrelated log entry").digest()
        root = hashlib.sha256(b"\1" + entry + sibling).digest()
        prefix = b"oid/1.3.6.1.4.1."
        origin = prefix + f"{cosigner}.0.{MTC_LOG}".encode()
        message = (
            b"subtree/v1\n\0"
            + u(1, len(prefix) + len(cosigner))
            + prefix
            + cosigner.encode()
            + u(8, 0)
            + u(1, len(origin))
            + origin
            + u(8, 0)
            + u(8, 2)
            + root
        )
        signature = bytearray(self.sign(message))
        if corrupt:
            signature[-1] ^= 1
        ident = self.ident(cosigner)
        cosignature = u(1, len(ident)) + ident + u(2, len(signature)) + signature
        proof = (
            u(2, 0)
            + u(6, 0)
            + u(6, 2)
            + u(2, len(sibling))
            + sibling
            + u(3, len(cosignature))
            + cosignature
        )
        return der_pem(der_seq(tbs, algorithm, der_tlv(3, b"\0" + proof)))


def openssl(*args, data=None):
    result = subprocess.run(
        [os.environ.get("PQC_OPENSSL", "openssl"), *map(str, args)],
        input=data,
        capture_output=True,
        timeout=10,
        check=True,
    )
    return result.stdout, result.stderr


class CA(HTTPServer):
    timeout = 0.1

    def __init__(self, path, scenario, cert, key, names):
        super().__init__(("127.0.0.1", 0), Handler)
        self.path = path
        self.scenario = scenario
        self.names = names
        self.cert, self.key = cert, key
        self.base = f"https://127.0.0.1:{self.server_port}"
        self.pub = path / "account.der"
        self.signature = path / "signature.der"
        self.clock = 0
        self.nonces = set()
        self.fresh = set()
        self.pq_posts = []
        self.pq_names = []
        self.hold_started = None
        self.pq_started = None
        self.classic_attempts = 0
        self.reused_nonce = False
        self.lost_nonce = None
        self.failed_renonce = False
        self.created = []
        self.finalized = []
        self.downloads = []
        self.download_at = None
        self.classic_download_at = None
        self.alt_polls = {}
        self.alt_urls = {}
        self.alt_standalone_first = None
        self.pq_order_polls = 0
        self.pq_polls_after_hold = 0
        self.pq_first_poll_after_hold = None
        self.pq_first_poll_after_hold_wall = None
        self.pq_invalid_sent = False
        self.failures = []
        self.orders = {}
        self.mtc = None
        if scenario in MTC_EXPECT or scenario in MTC_CONFIG:
            self.mtc = MTCIssuer(path)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        self.socket = context.wrap_socket(
            self.socket, server_side=True, do_handshake_on_connect=False
        )

    def get_request(self):
        client, address = super().get_request()
        client.settimeout(2)
        return client, address

    def handle_error(self, _request, _client_address):
        import sys

        self.failures.append(str(sys.exc_info()[1]))

    def cert_url(self, index):
        # pq-alt-query: a certificate URL whose query holds the only "/".
        if self.scenario == "pq-alt-query":
            return self.base + f"?cert/{index}"
        return self.base + f"/cert/{index}"

    def issue(self, index, csr, name, pq, variant=None):
        request = self.path / "request.der"
        request.write_bytes(csr)
        text, proof = openssl(
            "req", "-in", request, "-inform", "DER", "-noout", "-text", "-verify"
        )
        assert b"self-signature verify OK" in text + proof, (text, proof)
        assert re.search(
            rb"^\s*DNS:" + re.escape(name.encode()) + rb"\s*$", text, re.MULTILINE
        )
        if pq:
            assert b"Public Key Algorithm: ML-DSA-65" in text
            assert b"Signature Algorithm: ML-DSA-65" in text
        else:
            assert b"ASN1 OID: secp384r1" in text
            assert b"Signature Algorithm: ecdsa-with-SHA384" in text
        scenario = (variant or self.scenario) if pq else None
        if scenario == "pq-mtc-anchor-fifo" and pq:
            # Startup loaded a regular anchor; validation reopens it per order.
            # Swap in a FIFO without a writer before the PQ download.
            anchor = self.path / "mtc-ca.pem"
            if not stat.S_ISFIFO(anchor.lstat().st_mode):
                anchor.unlink()
                os.mkfifo(anchor)
        if scenario == "pq-mtc-anchor-junk" and pq:
            # nginx -t accepted a clean anchor. Append a byte to the DER of
            # its certificate inside the PEM payload before the PQ download:
            # a DER parser that ignores trailing bytes still reads the CA.
            anchor = self.path / "mtc-ca.pem"
            anchor.write_bytes(der_pem(pem_der(self.mtc.anchor()) + b"\0"))
        if scenario in MTC_EXPECT:
            # The anchored CA proves a certificate naming another CA.
            other = scenario == "pq-mtc-wrong-ca"
            return self.mtc.leaf(
                csr,
                cosigner=MTC_OTHER_CA_ID if other else MTC_CA_ID,
                corrupt=scenario == "pq-mtc-corrupt",
                proof_oid=(
                    MTC_PROOF_EXP_OID
                    if scenario == "pq-mtc-good-exp-oid"
                    else MTC_PROOF_OID
                ),
            )
        issuer, issuer_key = self.cert, self.key
        validity = ["-days", 2]
        extensions = ["-copy_extensions", "copy"]
        if scenario == "pq-key-mismatch":
            # A well-formed ML-DSA-65 request for the same name, another key.
            openssl(
                "req",
                "-new",
                "-newkey",
                "ML-DSA-65",
                "-nodes",
                "-subj",
                "/CN=other",
                "-addext",
                f"subjectAltName=DNS:{name}",
                "-keyout",
                self.path / "other.key",
                "-outform",
                "DER",
                "-out",
                request,
            )
        if scenario == "pq-san-mismatch":
            (self.path / "san.ext").write_text(
                "subjectAltName=DNS:wrong.example.test\n"
            )
            extensions = ["-extfile", self.path / "san.ext"]
        if scenario == "pq-expired":
            validity = [
                "-not_before",
                "20200101000000Z",
                "-not_after",
                "20200102000000Z",
            ]
        if scenario == "pq-anchor-mismatch":
            issuer, issuer_key = self.path / "wrong-ca.pem", self.path / "wrong-ca.key"
            openssl(
                "req",
                "-new",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-days",
                2,
                "-subj",
                "/CN=Wrong CA",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout",
                issuer_key,
                "-out",
                issuer,
            )
        leaf, _ = openssl(
            "x509",
            "-req",
            "-in",
            request,
            "-inform",
            "DER",
            "-CA",
            issuer,
            "-CAkey",
            issuer_key,
            "-set_serial",
            index + 10,
            *validity,
            *extensions,
        )
        if scenario == "pq-mtc":
            # Only the signature algorithm changes: an MTC-shaped leaf whose
            # key, name and validity are otherwise exactly right.
            der = pem_der(leaf)
            assert der.count(ECDSA_SHA256_OID) == 2, der.hex()
            leaf = der_pem(der.replace(ECDSA_SHA256_OID, MTC_PROOF_OID))
        return leaf + issuer.read_bytes()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def reply(
        self,
        status,
        value=None,
        location=None,
        fresh=False,
        retry_after=None,
        headers=(),
    ):
        ca = self.server
        ca.clock += 1
        nonce = f"loopback-{ca.server_port}-nonce-{ca.clock}"
        ca.nonces.add(nonce)
        if fresh:
            ca.fresh.add(nonce)
        body = value if isinstance(value, bytes) else json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Replay-Nonce", nonce)
        if retry_after is not None:
            self.send_header("Retry-After", str(retry_after))
        if status >= 400:
            self.send_header("Content-Type", "application/problem+json")
        elif not isinstance(value, bytes):
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if location:
            self.send_header("Location", ca.base + location)
        for name, header in headers:
            self.send_header(name, header)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def reply_headers_only(self, status, value, location):
        ca = self.server
        ca.clock += 1
        nonce = f"loopback-{ca.server_port}-nonce-{ca.clock}"
        ca.nonces.add(nonce)
        body = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Replay-Nonce", nonce)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Location", ca.base + location)
        self.end_headers()
        self.wfile.flush()
        self.close_connection = True

    def do_GET(self):
        ca = self.server
        if self.path == "/nonce":
            if (
                ca.scenario == "bad-nonce-refresh-failure"
                and ca.pq_names
                and not ca.failed_renonce
            ):
                ca.failed_renonce = True
                self.reply(500, {})
                return
            self.reply(204, b"", fresh=True)
            return
        assert self.path == "/directory", self.path
        profiles = {PQ: DESCRIPTION}
        if ca.scenario == "valid-uri":
            profiles = {PQ: ca.base + "/description?escaped=%5B#details"}
        if ca.scenario == "valid-ipv6":
            profiles = {PQ: "https://[2001:db8::1]/profile"}
        if ca.scenario == "valid-file-uri":
            profiles = {PQ: "file:///tmp/ml-dsa-65.txt"}
        if ca.scenario == "plain-description":
            profiles = {PQ: "Test ML-DSA-65 X.509"}
        if ca.scenario in MALFORMED:
            profiles = {PQ: MALFORMED[ca.scenario]}
        if ca.scenario == "unknown":
            profiles = {"another-profile": DESCRIPTION}
        if ca.scenario == "invalid":
            profiles = {PQ: {"key_type": "ML-DSA-65"}}
        if ca.scenario == "empty":
            profiles = {PQ: ""}
        value = {
            "newNonce": ca.base + "/nonce",
            "newAccount": ca.base + "/account",
            "newOrder": ca.base + "/new-order",
        }
        if ca.scenario != "absent":
            value["meta"] = {"profiles": profiles}
        body = json.dumps(value).encode()
        if ca.scenario == "duplicate":
            body = body.replace(
                b'"test-mldsa65":',
                b'"test-mldsa65": "data:,duplicate", "test-mldsa65":',
            )
        if ca.scenario == "oversized":
            body = body.replace(DESCRIPTION.encode(), b"data:," + b"a" * 2048)
        self.reply(200, body)

    def signed(self):
        ca = self.server
        assert self.headers["Content-Type"] == "application/jose+json"
        length = int(self.headers["Content-Length"])
        assert 0 < length < 65536
        env = json.loads(self.rfile.read(length))
        assert set(env) == {"protected", "payload", "signature"}
        meta = json.loads(b64(env["protected"]))
        # A query-only URL is requested as "/?query" but signed as given.
        urls = {ca.base + self.path}
        if self.path.startswith("/?"):
            urls.add(ca.base + self.path[1:])
        assert meta["alg"] == "ES384" and meta["url"] in urls, meta["url"]
        self.signed_url = meta["url"]
        ca.reused_nonce = meta["nonce"] not in ca.nonces
        assert not ca.reused_nonce or (
            ca.scenario == "lost-new-order-response" and meta["nonce"] == ca.lost_nonce
        ), "nonce must be issued and single use"
        if not ca.reused_nonce:
            ca.nonces.remove(meta["nonce"])
        if self.path == "/account":
            assert set(meta) == {"jwk", "alg", "nonce", "url"}
            assert not ca.pub.exists(), "one account per directory"
            jwk = meta["jwk"]
            assert set(jwk) == {"kty", "crv", "x", "y"}
            assert (jwk["kty"], jwk["crv"]) == ("EC", "P-384")
            point = b64(jwk["x"]) + b64(jwk["y"])
            assert len(point) == 96
            # DER SubjectPublicKeyInfo header for a P-384 uncompressed point.
            ca.pub.write_bytes(
                bytes.fromhex("3076301006072a8648ce3d020106052b8104002203620004")
                + point
            )
        else:
            assert set(meta) == {"kid", "alg", "nonce", "url"}
            assert meta["kid"] == ca.base + "/account-id"
        signature = b64(env["signature"])
        assert len(signature) == 96
        integers = der_int(signature[:48]) + der_int(signature[48:])
        ca.signature.write_bytes(bytes((48, len(integers))) + integers)
        openssl(
            "dgst",
            "-sha384",
            "-keyform",
            "DER",
            "-verify",
            ca.pub,
            "-signature",
            ca.signature,
            data=f"{env['protected']}.{env['payload']}".encode(),
        )
        return b64(env["payload"]), meta["nonce"]

    def do_POST(self):
        ca = self.server
        payload, nonce = self.signed()
        data = json.loads(payload) if payload else None
        if self.path == "/account":
            assert data["termsOfServiceAgreed"] is True
            self.reply(201, {}, location="/account-id")
            return
        if self.path == "/new-order":
            identifiers = data["identifiers"]
            name = identifiers[0]["value"]
            assert name in ca.names
            expected = {"identifiers": [{"type": "dns", "value": name}]}
            profile = data.get("profile")
            if profile == PQ:
                expected["profile"] = PQ
                assert data == expected
                ca.pq_posts.append((payload, nonce))
                ca.pq_names.append(name)
                attempt = ca.pq_names.count(name)
                if ca.scenario == "bad-nonce-refresh-failure" and attempt == 2:
                    assert ca.failed_renonce, (
                        "PQ retry preceded the failed nonce refresh"
                    )
                if (
                    ca.scenario in {"bad-nonce", "bad-nonce-refresh-failure"}
                    and attempt == 1
                ):
                    ca.fresh.clear()
                    self.reply(400, BAD_NONCE, fresh=True)
                    return
                if ca.scenario == "bad-nonce":
                    check_nonce_retry(ca.pq_posts[0], ca.pq_posts[-1], ca.fresh)
                if ca.scenario == "lost-new-order-response" and ca.reused_nonce:
                    ca.fresh.clear()
                    self.reply(400, BAD_NONCE, fresh=True)
                    return
                if ca.scenario == "rejected":
                    self.reply(400, BAD_PROFILE)
                    return
                if ca.scenario == "ambiguous-type" and attempt == 1:
                    self.reply(
                        400,
                        b'{"type":"urn:ietf:params:acme:error:invalidProfile",'
                        b'"type":"urn:ietf:params:acme:error:serverInternal"}',
                    )
                    return
                if ca.scenario == "crossed-hold":
                    if name == NAME and attempt == 2:
                        self.reply(429, {}, retry_after=5)
                        return
                    if attempt == 1:
                        self.reply(400, {})
                        return
                    if name == OTHER:
                        assert ca.pq_names == [NAME, OTHER, NAME, OTHER], ca.pq_names
                        # The second sweep's CA hold kept OTHER out until its
                        # own first backoff elapsed. NAME is still backing off
                        # when OTHER starts this order. Hold the serial slot
                        # beyond that deadline before we let the sweep rearm.
                        time.sleep(6)
                if ca.scenario == "preallocation-hold":
                    ca.pq_started = time.monotonic()
                if ca.scenario == "retry-after-max":
                    ca.pq_started = time.monotonic()
                if ca.scenario in {
                    "classical-crossed-hold",
                    "alpn-crossed-hold",
                    "alpn-crossed-error",
                    "pq-resume-ca-hold",
                    "pq-alt-classical",
                }:
                    ca.pq_started = time.monotonic()
            elif ca.scenario != "baseline":
                expected["profile"] = CLASSIC
                ca.classic_attempts += 1
                if (
                    ca.scenario
                    in {
                        "classical-crossed-hold",
                        "alpn-crossed-hold",
                        "alpn-crossed-error",
                        "pq-resume-ca-hold",
                        "pq-alt-classical",
                    }
                    and ca.classic_attempts == 1
                ):
                    ca.hold_started = time.monotonic()
                    self.reply(500, {})
                    return
                if ca.scenario == "pq-resume-ca-hold" and ca.classic_attempts == 2:
                    ca.hold_started = time.monotonic()
                    self.reply(429, {}, retry_after=12)
                    return
                if (
                    ca.scenario in {"alpn-crossed-hold", "alpn-crossed-error"}
                    and ca.classic_attempts == 2
                ):
                    assert PQ in ca.finalized or ca.pq_invalid_sent, (
                        "classical order started during live PQ ALPN challenge"
                    )
            assert data == expected, data
            index = len(ca.created)
            ca.created.append(profile)
            ca.orders[index] = {
                "profile": profile,
                "name": name,
                "approved": False,
                "leaf": None,
                "finalize_attempts": 0,
                "polls": 0,
            }
            if (
                ca.scenario == "gateway-after-new-order"
                and profile == PQ
                and ca.pq_names.count(name) == 1
            ):
                self.reply(502, {})
                return
            if (
                ca.scenario == "lost-new-order-response"
                and profile == PQ
                and ca.pq_names.count(name) == 1
            ):
                ca.lost_nonce = nonce
                self.reply_headers_only(
                    201,
                    {
                        "status": "pending",
                        "profile": profile,
                        "authorizations": [ca.base + f"/authz/{index}"],
                        "finalize": ca.base + f"/finalize/{index}",
                    },
                    f"/order/{index}",
                )
                return
            returned = (
                CLASSIC if profile == PQ and ca.scenario == "mismatch" else profile
            )
            self.reply(
                201,
                {
                    "status": "pending",
                    "profile": returned,
                    "authorizations": [ca.base + f"/authz/{index}"],
                    "finalize": ca.base + f"/finalize/{index}",
                },
                location=f"/order/{index}",
            )
            return
        if self.path.startswith("/?"):
            # A query-only URL routes on the query's last two segments.
            action, raw = self.path[2:].split("/")[-2:]
        else:
            action, raw = self.path[1:].split("/")
        index = int(raw)
        order = ca.orders[index]
        if action == "authz":
            assert payload == b""
            pending_pq_alpn = (
                ca.scenario in {"alpn-crossed-hold", "alpn-crossed-error"}
                and order["profile"] == PQ
                and time.monotonic() - ca.pq_started < 8
            )
            invalid_pq_alpn = (
                ca.scenario == "alpn-crossed-error"
                and order["profile"] == PQ
                and order["approved"]
                and not pending_pq_alpn
            )
            if invalid_pq_alpn:
                ca.pq_invalid_sent = True
            self.reply(
                200,
                {
                    "identifier": {"type": "dns", "value": order["name"]},
                    "status": (
                        "invalid"
                        if invalid_pq_alpn
                        else "valid"
                        if order["approved"] and not pending_pq_alpn
                        else "pending"
                    ),
                    "challenges": [
                        {
                            "type": (
                                "tls-alpn-01"
                                if ca.scenario
                                in {"alpn-crossed-hold", "alpn-crossed-error"}
                                else "http-01"
                            ),
                            "url": ca.base + f"/challenge/{index}",
                            "token": f"token-{index}",
                        }
                    ],
                },
            )
        elif action == "challenge":
            assert data == {}
            order["approved"] = True
            self.reply(200, {"status": "valid"})
        elif action == "finalize":
            assert order["approved"] and set(data) == {"csr"}
            order["finalize_attempts"] += 1
            if (
                ca.scenario
                in {
                    "order-not-ready",
                    "ambiguous-poll-status",
                    "classical-crossed-hold",
                    "pq-resume-ca-hold",
                    "pq-poll-exhausted",
                }
                and order["profile"] == PQ
                and order["finalize_attempts"] == 1
            ):
                self.reply(403, ORDER_NOT_READY)
                return
            assert order["leaf"] is None, "finalize must not be repeated"
            pq = order["profile"] == PQ
            order["csr"] = b64(data["csr"])
            order["leaf"] = ca.issue(index, order["csr"], order["name"], pq)
            ca.finalized.append(order["profile"])
            self.reply(
                200,
                {
                    "status": "processing"
                    if (
                        ca.scenario in {"preallocation-hold", "retry-after-max"}
                        and not pq
                    )
                    or (ca.scenario == "pq-processing" and pq)
                    else "valid",
                    "profile": order["profile"],
                    "certificate": ca.cert_url(index),
                },
            )
        elif action == "order":
            assert payload == b""
            if order["profile"] == PQ:
                ca.pq_order_polls += 1
                if ca.scenario == "pq-resume-ca-hold" and ca.classic_attempts >= 2:
                    ca.pq_polls_after_hold += 1
                    if ca.pq_first_poll_after_hold is None:
                        ca.pq_first_poll_after_hold = time.monotonic()
                        ca.pq_first_poll_after_hold_wall = time.time()
            if ca.scenario == "classical-long-hold" and order["profile"] != PQ:
                ca.hold_started = time.monotonic()
                self.reply(429, {}, retry_after=3600)
                return
            if (
                ca.scenario
                in {
                    "order-not-ready",
                    "ambiguous-poll-status",
                    "classical-crossed-hold",
                    "pq-resume-ca-hold",
                    "pq-poll-exhausted",
                }
                and order["profile"] == PQ
                and order["leaf"] is None
            ):
                if ca.scenario == "pq-poll-exhausted":
                    order["polls"] += 1
                    if order["polls"] == 180:
                        ca.hold_started = time.monotonic()
                        self.reply(429, {}, retry_after=3600)
                    else:
                        self.reply(200, {"status": "pending", "profile": PQ})
                    return
                if ca.scenario == "ambiguous-poll-status":
                    self.reply(
                        200,
                        b'{"status":"ready","status":"invalid",'
                        b'"profile":"test-mldsa65"}',
                    )
                    return
                if (
                    ca.scenario
                    in {
                        "classical-crossed-hold",
                        "pq-resume-ca-hold",
                    }
                    and time.monotonic() - ca.pq_started < 6
                ):
                    self.reply(200, {"status": "pending", "profile": PQ})
                    return
                self.reply(200, {"status": "ready", "profile": PQ})
                return
            assert order["leaf"] is not None
            if ca.scenario == "preallocation-hold" and ca.hold_started is None:
                # A classical order survives one transient poll failure. This
                # leaves a CA hold without either a classical backoff or a PQ
                # attempt array to incidentally force a timely next sweep.
                ca.hold_started = time.monotonic()
                self.reply(429, {}, retry_after=10)
                return
            if ca.scenario == "retry-after-max" and order["profile"] != PQ:
                order["polls"] += 1
                if order["polls"] == 1:
                    ca.hold_started = time.monotonic()
                    self.reply(429, {}, retry_after=5)
                    return
                if order["polls"] == 2:
                    assert time.monotonic() - ca.hold_started >= 4, (
                        "order resource was polled before Retry-After elapsed"
                    )
                    self.reply(429, {}, retry_after=1)
                    return
            valid = {"status": "valid", "certificate": ca.cert_url(index)}
            if order["profile"] == PQ:
                valid["profile"] = PQ
                if ca.scenario == "pq-cert-missing":
                    del valid["certificate"]
                elif ca.scenario == "pq-cert-duplicate":
                    body = json.dumps(valid).encode()
                    url = json.dumps(valid["certificate"]).encode()
                    self.reply(200, body[:-1] + b', "certificate": ' + url + b"}")
                    return
            self.reply(200, valid)
        elif action.startswith("alt-"):
            assert payload == b"" and order["profile"] == PQ, action
            assert ca.scenario in ALT_EXPECT and order["leaf"] is not None
            if ca.alt_standalone_first is None:
                notes = (ca.path / "error.log").read_text()
                ca.alt_standalone_first = "standalone candidate ready" in notes
            variant = int(action[4:])
            ca.alt_urls.setdefault(variant, []).append(self.signed_url)
            polls = ca.alt_polls.setdefault(variant, [])
            polls.append(time.monotonic())
            self.alternate(order, index, variant, len(polls))
        else:
            assert action == "cert" and payload == b""
            ca.downloads.append(order["profile"])
            ca.download_at = time.monotonic()
            if order["profile"] != PQ:
                ca.classic_download_at = ca.download_at
            if ca.scenario == "classical-download-hold":
                ca.hold_started = ca.download_at
                self.reply(429, {}, retry_after=3600)
                return
            body = order["leaf"]
            if order["profile"] == PQ and ca.scenario == "pq-truncated":
                # A complete leaf followed by an intermediate cut mid-base64.
                issuer = ca.cert.read_bytes()
                body = body[: len(body) - len(issuer) // 2]
            if order["profile"] == PQ and ca.scenario == "pq-oversized":
                body += b"#" * (300 * 1024)
            links = alt_links(ca, index) if order["profile"] == PQ else ()
            self.reply(200, body, headers=links)

    def alternate(self, order, index, variant, poll):
        ca = self.server
        scenario = ca.scenario
        leaf = order["leaf"]
        if scenario == "pq-alt-valid":
            if variant == 1 and poll == 1:
                self.reply(202, b"", retry_after=2)
                return
            assert variant in {1, 2}, variant
            self.reply(200, leaf)
        elif scenario == "pq-alt-classical":
            assert variant == 1, variant
            if ca.classic_download_at is None:
                self.reply(202, b"", retry_after=2)
                return
            self.reply(200, leaf)
        elif scenario in {"pq-alt-limit", "pq-alt-escaped", "pq-alt-anchor"}:
            assert variant in {1, 2}, f"alternate {variant} should not be polled"
            self.reply(200, leaf)
        elif scenario == "pq-alt-bad-retry":
            retry = {1: "soon", 2: "Thu, 99 Dec 2026 25:61:00 GMT"}[variant]
            self.reply(202, b"", retry_after=retry)
        elif scenario == "pq-alt-bad-chain":
            if variant == 1:
                name = order["name"]
                self.reply(
                    200, ca.issue(index, order["csr"], name, True, "pq-san-mismatch")
                )
                return
            assert variant == 2, variant
            self.reply(404, {})
        elif scenario == "pq-alt-query":
            assert variant in {1, 2}, f"alternate {variant} should not be polled"
            self.reply(200, leaf)
        elif scenario == "pq-alt-date":
            if variant == 2:
                # The date fields parse, but the zone is not GMT.
                self.reply(202, b"", retry_after="Sun, 06 Nov 1994 08:49:37 XYZ")
                return
            # Each HTTP-date form waits; then the alternate is ready.
            when = time.gmtime(time.time() + 3)
            forms = (
                time.asctime(when),
                time.strftime("%A, %d-%b-%y %H:%M:%S GMT", when),
                time.strftime("%a, %d %b %Y %H:%M:%S GMT", when),
            )
            if poll <= len(forms):
                self.reply(202, b"", retry_after=forms[poll - 1])
                return
            self.reply(200, leaf)
        elif scenario == "pq-alt-rate-limit":
            if variant == 1:
                self.reply(429, {}, retry_after=3)
                return
            assert variant == 2, variant
            if 1 not in ca.alt_polls:
                # Polled first: wait one second, less than the 429 hold.
                self.reply(202, b"", retry_after=1)
                return
            self.reply(200, leaf)
        elif scenario == "pq-alt-exhausted":
            if variant == 1:
                self.reply(202, b"", retry_after=1)
            elif poll == 1:
                self.reply(202, b"")
            else:
                self.reply(202, b"", retry_after=7200)
        else:
            raise AssertionError(f"{scenario}: alternate {variant} was polled")


def alt_links(ca, index):
    """Link headers naming alternates in the PQ certificate response."""
    scenario = ca.scenario
    two = f'</alt-1/{index}>;rel="alternate", </alt-2/{index}>;rel="alternate"'
    if scenario == "pq-alt-valid":
        # One absolute URL; one absolute path with another relation type.
        value = f'<{ca.base}/alt-1/{index}>;rel="alternate", '
        value += f'</alt-2/{index}> ; rel="up alternate"; title="landmark"'
        return [("Link", value)]
    if scenario == "pq-alt-classical":
        return [("Link", f"<{ca.base}/alt-1/{index}>; rel=alternate")]
    if scenario == "pq-alt-refused":
        port = ca.server_port
        refused = ", ".join(
            f'<{url}>;rel="alternate"'
            for url in (
                f"https://127.0.0.2:{port}/alt-1/{index}",
                f"http://127.0.0.1:{port}/alt-1/{index}",
                f"alt-1/{index}",
                f"//127.0.0.1:{port}/alt-1/{index}",
                f"{ca.base}/cert/{index}",
            )
        )
        # Another relation, and a rel that only counts the first time.
        refused += f', </alt-2/{index}>;rel="up"'
        refused += f', </alt-2/{index}>;rel=next;rel="alternate"'
        # A malformed field is dropped whole, even its valid alternate.
        return [("Link", refused), ("Link", f'</alt-2/{index}>;rel="alternate", x')]
    if scenario == "pq-alt-limit":
        dup = f'</alt-1/{index}>;rel="alternate", '
        # Another spelling of alt-1 and of the certificate URL takes no slot.
        padded = f"https://127.0.0.1:0{ca.server_port}"
        dup += f'<{padded}/alt-1/{index}>;rel="alternate", '
        dup += f'<{padded}/cert/{index}>;rel="alternate", '
        # Escaped unreserved characters are another spelling too.
        dup += f'</%63ert/{index}>;rel="alternate", '
        dup += f'</alt%2d1/{index}>;rel="alternate", '
        # A dot segment or fragment is refused, whatever it resolves to.
        for target in ("/cert/./", "/alt-1/../cert/", "/x/%2E%2e/cert/"):
            dup += f'<{target}{index}>;rel="alternate", '
        dup += f'<{ca.base}/cert/{index}#f>;rel="alternate", '
        extra = f', </alt-3/{index}>;rel="alternate"'
        return [
            ("Link", dup + two + extra),
            ("Link", f'</alt-4/{index}>;rel="alternate"'),
        ]
    if scenario == "pq-alt-escaped":
        # Quoted-pairs unescape before matching: "alternate\s" is another
        # relation; "altern\ate" and a list after an escaped quote match.
        value = f'</alt-3/{index}>;rel="alternate\\s", '
        value += f'</alt-1/{index}>;rel="altern\\ate", '
        value += f'</alt-2/{index}>;rel="x\\"y alternate"'
        return [("Link", value)]
    if scenario == "pq-alt-anchor":
        # Anchored links describe another context and take no slot.
        value = f'</alt-3/{index}>;anchor="#x";rel="alternate", '
        value += f"</alt-4/{index}>;rel=alternate;Anchor, "
        value += f'</alt-1/{index}>;rel="alternate"'
        return [("Link", value), ("Link", f'</alt-2/{index}>;rel="alternate"')]
    if scenario == "pq-alt-query":
        # Invalid escapes take no slot. A query-only URL is valid and its
        # query is not a path; with an empty path spelled "/" it is the same
        # resource. The certificate URL has a query too, so "/alt-2" must
        # resolve against the authority before its "?".
        value = f'</alt%ZZ/{index}>;rel="alternate", '
        value += f'</alt-%2/{index}>;rel="alternate", '
        value += f'<{ca.base}?x/../alt-1/{index}>;rel="alternate", '
        value += f'<{ca.base}/?x/../alt-1/{index}>;rel="alternate", '
        value += f'</alt-2/{index}>;rel="alternate"'
        return [("Link", value)]
    if scenario == "pq-alt-nomem":
        # A test build fails the allocation for this target (out of memory).
        nomem = f'</alt-nomem/{index}>;rel="alternate"'
        return [("Link", f"{two}, {nomem}")]
    if scenario in ALT_EXPECT:
        return [("Link", two)]
    return ()


def mtc_expect():
    expect = os.environ.get("PQC_EXPECT_MTC")
    assert expect in {"verify", "fail-open"}, "set PQC_EXPECT_MTC"
    return expect


def mtc_anchor(ca, anchor, cert):
    """Write the scenario's MTC CA anchor file; return its directive."""
    scenario, issuer = ca.scenario, ca.mtc
    blocks = {
        "pq-mtc-wrong-ca": lambda: issuer.anchor(MTC_OTHER_CA_ID),
        # The leaf serial is (1 << 48) | 0, just below this CA's range.
        "pq-mtc-serial-range": lambda: issuer.anchor(low=MTC_MIN_SERIAL + 1),
        "pq-mtc-good-id-pe": lambda: issuer.anchor(ext=MTC_CA_EXT_ID_PE),
        "mtc-ca-malformed": lambda: (
            b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"
        ),
        "mtc-ca-not-mtc": lambda: issuer.anchor() + cert.read_bytes(),
        # A valid CA, then one whose CA ID component starts with a 0x80
        # continuation byte: one bad CA fails the whole bundle.
        "mtc-ca-bad-id": lambda: issuer.anchor() + issuer.anchor(ident=b"\x80\x01"),
        # Two CAs with distinct IDs; the certificate names the second one.
        "pq-mtc-good-second-ca": lambda: (
            issuer.anchor(MTC_OTHER_CA_ID) + issuer.anchor()
        ),
    }
    if scenario == "mtc-ca-directory":
        # Opening a directory succeeds; only the read fails with EISDIR.
        anchor.mkdir()
    elif scenario == "mtc-ca-fifo":
        # No writer ever opens it: a blocking open would hang nginx -t.
        os.mkfifo(anchor)
    elif scenario == "mtc-ca-read-error":
        # A regular file whose first read fails: address 0 of nginx itself.
        anchor.symlink_to("/proc/self/mem")
    elif scenario == "mtc-ca-grown":
        # A regular file of size 0 that still returns bytes.
        anchor.symlink_to("/proc/self/status")
    elif scenario == "mtc-ca-oversized":
        # The smallest size refused: the PEM parsers take an int length.
        anchor.write_bytes(issuer.anchor())
        os.truncate(anchor, (1 << 31) - 1)
    elif scenario != "mtc-ca-unreadable":
        anchor.write_bytes(blocks.get(scenario, issuer.anchor)())
    reserved = f" landmarks={anchor}" if scenario == "mtc-ca-reserved" else ""
    return f"autocert_pqc_mtc_ca {anchor}{reserved};"


def check_mtc_config(scenario, nginx_args, log, anchor):
    expected = MTC_CONFIG[scenario]
    if mtc_expect() == "fail-open" and scenario in MTC_CONFIG_SHAPE_ONLY:
        expected = None
    checked = subprocess.run(
        [*nginx_args, "-t"], capture_output=True, timeout=10, check=False
    )
    notes = checked.stderr.decode() + log.read_text()
    if expected is None:
        assert checked.returncode == 0, notes
        assert "MTC CA anchor" not in notes, notes
        print(f"PASS {scenario}: anchor shape accepted without the MTC API")
        return
    expected = expected.format(path=anchor)
    assert checked.returncode != 0, f"{scenario} passed nginx -t: {notes}"
    assert expected in notes, notes
    print(f"PASS {scenario}: {expected}")


def check_pq_download(scenario, log, proc, ca, hashes):
    """One PQ download per order; a rejected one never replaces anything."""
    mtc = scenario == "pq-mtc" or scenario in MTC_EXPECT
    verify = mtc and mtc_expect() == "verify"
    if scenario == "pq-mtc":
        accepted = not verify
    elif not mtc:
        accepted = False
    elif verify:
        accepted = MTC_EXPECT[scenario] is None
    else:
        # Without the proof API only an issuance anchor still rejects an MTC.
        accepted = scenario != "pq-mtc-good-issuance"
    outcome = "validated (not published)" if accepted else "ML-DSA-65 order failed"
    wait_for(
        lambda: outcome in log.read_text(),
        proc,
        ca,
        log,
        f"{scenario}: PQ order did not reach '{outcome}'",
    )
    notes = log.read_text()
    verifier = "carries an MTC proof that"
    warning = "cannot verify MTC proofs; accepting the PQ certificate"
    verified = "autocert: verified the MTC proof of the PQ certificate"
    unverified = f'MTC proof of the PQ certificate for "{NAME}" does not verify'
    if not accepted:
        assert "validated (not published)" not in notes
    if not mtc:
        assert PQ_REJECTED[scenario] in notes, notes[-2500:]
    elif not verify:
        # The no-MTC control: a corrupt, wrong-CA, out-of-range, unanchored
        # or FIFO-anchored proof passes unverified, with the upgrade warning.
        assert verified not in notes and verifier not in notes, notes[-2500:]
        if accepted:
            assert warning in notes, notes[-2500:]
            assert "Upgrade to a TLS library that can verify MTC proofs" in notes
        else:
            assert f'downloaded chain for "{NAME}" does not verify' in notes
            assert warning not in notes
    elif accepted:
        assert f'{verified} for "{NAME}" against' in notes, notes[-2500:]
        assert warning not in notes and verifier not in notes
    else:
        assert MTC_EXPECT.get(scenario, verifier) in notes, notes[-2500:]
        assert verified not in notes and warning not in notes
        if scenario not in {
            "pq-mtc",
            "pq-mtc-no-anchor",
            "pq-mtc-anchor-fifo",
            "pq-mtc-anchor-junk",
        }:
            assert unverified in notes, notes[-2500:]
    # A transport failure re-polls the durable order and downloads once more.
    # A valid order without exactly one certificate URL downloads nothing.
    pq_downloads = {
        "pq-oversized": 2,
        "pq-cert-missing": 0,
        "pq-cert-duplicate": 0,
    }.get(scenario, 1)
    assert ca.created == ca.finalized == [CLASSIC, PQ], (ca.created, ca.finalized)
    assert ca.downloads == [CLASSIC, *([PQ] * pq_downloads)], ca.downloads
    assert len(ca.pq_posts) == 1, ca.pq_posts
    assert all(
        value == hashlib.sha256(chain.read_bytes()).digest()
        for chain, value in hashes.items()
    ), "a PQ download replaced the published classical certificate"
    assert not ca.failures, ca.failures
    verdict = (
        ("verified" if verify else "accepted with warning") if accepted else "rejected"
    )
    print(f"PASS {scenario}: {verdict}")


def check_pq_alternates(scenario, log, proc, ca, hashes):
    """The standalone candidate stands; each alternate is bounded and isolated."""
    expect = ALT_EXPECT[scenario]
    wait_for(
        lambda: "ML-DSA-65 order validated (not published)" in log.read_text(),
        proc,
        ca,
        log,
        f"{scenario}: PQ order did not complete",
        timeout=40,
    )
    notes = log.read_text()
    assert notes.count("ML-DSA-65 standalone candidate ready") == 1, notes[-2500:]
    standalone = notes.index("ML-DSA-65 standalone candidate ready")
    polls = {n: len(times) for n, times in ca.alt_polls.items()}
    if "polls" in expect:
        assert polls == expect["polls"], polls
    if ca.alt_polls:
        assert ca.alt_standalone_first, "alternate polled before the standalone"
    for text, count in expect["logs"].items():
        assert notes.count(text) == count, (text, notes.count(text), notes[-3000:])
    for variant in (1, 2):
        line = f"ML-DSA-65 alternate {variant} candidate ready"
        assert (line in notes) == (variant in expect["valid"]), (line, notes[-2500:])
        if line in notes:
            assert notes.index(line) > standalone
    for variant, seconds in expect.get("gaps", {}).items():
        times = ca.alt_polls[variant]
        gaps = [later - earlier for earlier, later in itertools.pairwise(times)]
        assert gaps and min(gaps) >= seconds - 0.1, (variant, gaps)
    if scenario == "pq-alt-query":
        # The query-only spelling came first and was signed as given; the
        # absolute-path link resolved against the certificate URL's origin.
        (index,) = (i for i, order in ca.orders.items() if order["profile"] == PQ)
        assert ca.alt_urls[1] == [f"{ca.base}?x/../alt-1/{index}"], ca.alt_urls
        assert ca.alt_urls[2][0].startswith(f"{ca.base}/alt-2/"), ca.alt_urls
    if scenario == "pq-alt-rate-limit":
        # Either alternate may be polled first. The quarantined one's
        # Retry-After: 3 still holds the other's next poll.
        (rate_limited,) = ca.alt_polls[1]
        later = [t for t in ca.alt_polls[2] if t > rate_limited]
        assert len(ca.alt_polls[2]) <= 2 and later, ca.alt_polls
        assert later[0] - rate_limited >= 2.9, ca.alt_polls
    if scenario == "pq-alt-classical":
        # The classical renewal completed while the alternate was pending.
        times = ca.alt_polls[1]
        assert times[0] < ca.classic_download_at < times[-1], (
            times,
            ca.classic_download_at,
        )
        assert ca.created == ca.finalized == [PQ, CLASSIC], ca.created
        assert ca.downloads == [PQ, CLASSIC], ca.downloads
    else:
        assert ca.created == ca.finalized == [CLASSIC, PQ], ca.created
        assert ca.downloads == [CLASSIC, PQ], ca.downloads
    assert len(ca.pq_posts) == 1, ca.pq_posts
    assert all(
        value == hashlib.sha256(chain.read_bytes()).digest()
        for chain, value in hashes.items()
    ), "a PQ alternate replaced the published classical certificate"
    assert not ca.failures, ca.failures
    print(f"PASS {scenario}: alternates {polls}, valid {sorted(expect['valid'])}")


def check_nonce_retry(first, retry, fresh):
    assert retry[1] in fresh and retry[1] != first[1], "retry needs a fresh nonce"
    assert retry[0] == first[0], "badNonce retry changed the signed payload"


@contextmanager
def running_ca(path, scenario, cert, key, names):
    stopping = threading.Event()
    with CA(path, scenario, cert, key, names) as ca:

        def serve():
            while not stopping.is_set():
                ca.handle_request()

        server = threading.Thread(target=serve, daemon=True)
        server.start()
        try:
            yield ca
        finally:
            stopping.set()
            server.join(timeout=10)
            assert not server.is_alive(), "loopback CA did not stop"


def stop_nginx(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def wait_for(predicate, proc, ca, log, explanation, timeout=14):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        assert proc.poll() is None, f"nginx exited: {log.read_text()[-2500:]}"
        assert not ca.failures, ca.failures
        if predicate():
            return
        time.sleep(0.05)
    events = [line for line in log.read_text().splitlines() if "autocert:" in line]
    raise AssertionError(f"{explanation}: {events[-14:]}")


def run_case(nginx, root, cert, key, scenario):
    path = root / scenario
    path.mkdir()
    (path / "logs").mkdir()
    (path / "store").mkdir(mode=0o700)
    log = path / "error.log"
    log.touch()
    with ExitStack() as cleanup:
        names = (
            (NAME, OTHER) if scenario in {"crossed-hold", "mixed-policy"} else (NAME,)
        )
        ca = cleanup.enter_context(running_ca(path, scenario, cert, key, names))
        other = None
        if scenario in {
            "preallocation-hold",
            "classical-long-hold",
            "classical-download-hold",
        }:
            other_path = path / "unmapped-ca"
            other_path.mkdir()
            other = cleanup.enter_context(
                running_ca(other_path, "unmapped", cert, key, (OTHER,))
            )
        exercise_case(nginx, path, cert, log, ca, other, cleanup)


def exercise_case(nginx, path, cert, log, ca, other, cleanup):
    scenario = ca.scenario
    classic = None if scenario == "baseline" else CLASSIC
    selected_directory = (
        "/different-directory" if scenario == "other-ca" else "/directory"
    )
    config_profile = f"autocert_profile {classic};" if classic else ""
    challenge = (
        "autocert_challenge tls-alpn-01;"
        if scenario in {"alpn-crossed-hold", "alpn-crossed-error"}
        else ""
    )
    pqc_directory = (
        "https:///directory"
        if scenario == "invalid-config-directory"
        else f"{ca.base}{selected_directory}"
    )
    mapping = (
        f"autocert_pqc_profile {pqc_directory} {PQ} ML-DSA-65;"
        if classic and scenario != "mtc-ca-without-profile"
        else ""
    )
    mode = (
        "autocert_pqc off;"
        if scenario in {"off", "classical-long-hold", "classical-download-hold"}
        else ""
    )
    # Hold regressions must wake on the PQ deadline, not the short test TTL.
    ttl = (
        "0"
        if scenario
        in {
            "preallocation-hold",
            "crossed-hold",
            "retry-after-max",
            "classical-crossed-hold",
            "pq-alt-classical",
        }
        else "1s"
    )
    # An MTC proof is not an X.509 signature, so a chain anchor cannot pass it.
    unanchored = {"pq-mtc", *MTC_EXPECT} - {"pq-mtc-good-issuance"}
    issuance = (
        "" if scenario in unanchored else f"autocert_ca_issuance_certificate {cert};"
    )
    anchor = path / "mtc-ca.pem"
    mtc = (
        mtc_anchor(ca, anchor, cert)
        if ca.mtc and scenario != "pq-mtc-no-anchor"
        else ""
    )
    listener = f"unix:{path}/nginx.sock"
    config = path / "nginx.conf"
    other_server = (
        f"""
    server {{ listen {listener} ssl;
        server_name {OTHER}; autocert on;
        autocert_ca {other.base}/directory;
        autocert_ca_trusted_certificate {cert};
        autocert_ca_issuance_certificate {cert};
    }}
"""
        if other
        else ""
    )
    shared_server = (
        f"""
    server {{ listen {listener} ssl;
        server_name {OTHER}; autocert on; autocert_pqc off;
    }}
"""
        if scenario == "mixed-policy"
        else ""
    )
    primary_names = NAME if scenario == "mixed-policy" else " ".join(ca.names)
    config.write_text(
        f"""
daemon off;
master_process off;
pid {path}/nginx.pid;
error_log {log} debug;
events {{ worker_connections 64; }}
http {{
    autocert_ca {ca.base}/directory;
    autocert_ca_trusted_certificate {cert};
    {issuance}
    {mtc}
    autocert_store_path {path}/store;
    autocert_renew_before 1h;
    autocert_runtime_ttl {ttl};
    {config_profile}
    {challenge}
    {mapping}
    server {{ listen {listener} ssl;
        server_name {primary_names}; autocert on; {mode}
    }}
    {shared_server}
    {other_server}
}}
""",
        encoding="ascii",
    )
    nginx_args = [nginx, "-p", str(path), "-c", str(config), "-e", str(log)]
    if scenario == "invalid-config-directory":
        checked = subprocess.run(
            [*nginx_args, "-t"], capture_output=True, timeout=10, check=False
        )
        notes = checked.stderr.decode() + log.read_text()
        assert checked.returncode != 0, "hostless PQ directory passed nginx -t"
        assert "requires an exact HTTPS directory URL" in notes, notes
        print("PASS invalid-config-directory: hostless PQ directory rejected")
        return
    if scenario in MTC_CONFIG:
        check_mtc_config(scenario, nginx_args, log, anchor)
        return
    if scenario == "unavailable":
        checked = subprocess.run(
            [*nginx_args, "-t"], capture_output=True, timeout=10, check=True
        )
        notes = checked.stderr.decode() + log.read_text()
        assert "acme=classic(backend-algorithms-unavailable)" in notes, notes
    proc = subprocess.Popen(nginx_args, stdout=subprocess.DEVNULL)
    cleanup.callback(stop_nginx, proc)
    if scenario in {"classical-long-hold", "classical-download-hold"}:
        wait_for(
            lambda: ca.hold_started is not None,
            proc,
            ca,
            log,
            "classical CA did not enter its long poll hold",
        )
        wait_for(
            lambda: other.downloads == [CLASSIC],
            proc,
            ca,
            log,
            "other CA renewal remained blocked by the long poll hold",
            timeout=8,
        )
        assert not other.failures, other.failures
        assert other.download_at is not None
        assert other.download_at > ca.hold_started
        wait_for(
            (path / "store" / OTHER / "fullchain.pem").is_file,
            proc,
            ca,
            log,
            "other CA downloaded but did not publish its certificate",
        )
        assert ca.created == ca.finalized == [CLASSIC]
        assert ca.downloads == (
            [CLASSIC] if scenario == "classical-download-hold" else []
        )
        assert "deferring classical retry" in log.read_text()
        print(f"PASS {scenario}: other CA renewed during a 3600s hold")
        return
    if scenario == "pq-resume-ca-hold":
        wait_for(
            lambda: ca.classic_attempts == 2,
            proc,
            ca,
            log,
            "classical retry did not record the CA-wide hold",
            timeout=15,
        )
        assert ca.pq_order_polls > 0, "PQ order never reached its pause timer"
        wait_for(
            lambda: log.read_text().count(f'ACME order failed for "{NAME}"') >= 2,
            proc,
            ca,
            log,
            "classical 429 was not completed into a CA-wide hold",
        )
        time.sleep(3)
        assert ca.pq_polls_after_hold == 0, (
            "paused PQ order contacted the CA during its hold"
        )
        wait_for(
            lambda: "ML-DSA-65 order validated (not published)" in log.read_text(),
            proc,
            ca,
            log,
            "parked PQ order did not resume after the CA hold",
            timeout=20,
        )
        assert ca.pq_polls_after_hold > 0
        deadlines = [
            int(match.group(1))
            for match in re.finditer(
                r"Retry-After holds name index \d+ until (\d+)", log.read_text()
            )
        ]
        assert deadlines, "classical hold deadline was not recorded"
        assert ca.pq_first_poll_after_hold_wall >= max(deadlines), (
            "PQ order resumed before the effective CA deadline"
        )
        assert ca.pq_names == [NAME], ca.pq_names
        # The classical retry may also finalize while the PQ order downloads.
        assert ca.finalized.count(PQ) == 1, ca.finalized
        assert not ca.failures, ca.failures
        print("PASS pq-resume-ca-hold: PQ resumed only after the CA hold")
        return
    names = (*ca.names, *other.names) if other else ca.names
    hashes = {}
    for name in names:
        chain = path / "store" / name / "fullchain.pem"
        wait_for(
            chain.is_file,
            proc,
            ca,
            log,
            f"{name} was not published",
            timeout=30
            if scenario in {"classical-crossed-hold", "pq-alt-classical"}
            else 14,
        )
        hashes[chain] = hashlib.sha256(chain.read_bytes()).digest()
        text, _ = openssl("x509", "-in", chain, "-text", "-noout")
        assert b"ASN1 OID: secp384r1" in text
    if scenario == "pq-poll-exhausted":
        wait_for(
            lambda: ca.hold_started is not None,
            proc,
            ca,
            log,
            "PQ order did not exhaust its poll budget",
            timeout=200,
        )
        wait_for(
            lambda: "ML-DSA-65 order failed" in log.read_text(),
            proc,
            ca,
            log,
            "exhausted PQ order remained parked through Retry-After",
            timeout=5,
        )
        assert ca.orders[1]["polls"] == 180, ca.orders[1]["polls"]
        assert ca.pq_names == [NAME], ca.pq_names
        print("PASS pq-poll-exhausted: final 429 released the paused order")
        return
    if scenario in {*PQ_REJECTED, "pq-mtc", *MTC_EXPECT}:
        check_pq_download(scenario, log, proc, ca, hashes)
        return
    if scenario in ALT_EXPECT:
        check_pq_alternates(scenario, log, proc, ca, hashes)
        return
    if scenario == "alpn-crossed-error":
        assert ca.pq_invalid_sent, "PQ authorization did not fail"
        assert "ML-DSA-65 order failed" in log.read_text()
        assert ca.created == [PQ, CLASSIC], ca.created
        assert ca.finalized == ca.downloads == [CLASSIC]
        assert ca.classic_attempts == 2, ca.classic_attempts
        assert len(ca.pq_posts) == 1, ca.pq_posts
        assert not ca.failures, ca.failures
        print("PASS alpn-crossed-error: classical retry followed PQ cleanup")
        return
    if scenario in {
        "absent",
        "duplicate",
        "empty",
        "invalid",
        "unknown",
    }:
        wait_for(
            lambda: ca.pq_posts or "ML-DSA-65 order not eligible" in log.read_text(),
            proc,
            ca,
            log,
            "profile was not screened before order submission",
        )
        assert not ca.pq_posts, f"{scenario} advertisement caused a PQ POST"

    pq_expected = {
        "bad-nonce": 1,
        "bad-nonce-refresh-failure": 1,
        "plain-description": 1,
        "valid-uri": 1,
        "valid-ipv6": 1,
        "valid-file-uri": 1,
        "ambiguous-type": 1,
        "preallocation-hold": 1,
        "crossed-hold": 2,
        "retry-after-max": 1,
        "order-not-ready": 1,
        "pq-processing": 1,
        "classical-crossed-hold": 1,
        "alpn-crossed-hold": 1,
    }.get(scenario, 0)
    if scenario in {*MALFORMED, "oversized"}:
        pq_expected = 1
    if pq_expected:
        wait_for(
            lambda: log.read_text().count("validated (not published)") == pq_expected,
            proc,
            ca,
            log,
            f"{scenario}: expected signed ML-DSA-65 finalizes",
            timeout=30
            if scenario in {"crossed-hold", "classical-crossed-hold"}
            else 14,
        )
    if scenario == "ambiguous-poll-status":
        wait_for(
            lambda: "ML-DSA-65 order failed" in log.read_text(),
            proc,
            ca,
            log,
            "ambiguous poll status did not fail the PQ order",
        )
    completed = "scheduler sweep completed"
    if scenario == "crossed-hold":
        notes = log.read_text()
        assert f'ML-DSA-65 name "{NAME}" held by backoff' in notes
        assert "retry eligibility elapsed during sweep" in notes
        assert ca.pq_names == [NAME, OTHER, NAME, OTHER, NAME], ca.pq_names
        sweeps = 4
    elif other:
        assert not other.failures, other.failures
        assert other.finalized == other.created == other.downloads == [CLASSIC]
        assert not other.pq_posts
        assert ca.pq_started - ca.hold_started >= 9, "mapped CA acted during its hold"
        sweeps = 2
    elif scenario == "retry-after-max":
        assert ca.pq_started - ca.hold_started >= 4, (
            "shorter Retry-After replaced the longer hold"
        )
        sweeps = 2
    elif scenario == "classical-crossed-hold":
        assert ca.pq_started - ca.hold_started < 5
        sweeps = 2
    else:
        sweeps = (
            3
            if scenario
            in {
                "ambiguous-type",
                "gateway-after-new-order",
                "lost-new-order-response",
            }
            else 2
        )
    wait_for(
        lambda: log.read_text().count(completed) >= sweeps,
        proc,
        ca,
        log,
        "scheduler did not complete and rearm the expected sweeps",
    )
    classics = [classic] * len(ca.names)
    if scenario == "classical-crossed-hold":
        assert ca.finalized == [CLASSIC, PQ], ca.finalized
        assert ca.downloads == [CLASSIC, PQ], ca.downloads
        assert ca.created == [PQ, CLASSIC], ca.created
    elif scenario == "alpn-crossed-hold":
        assert ca.finalized == [PQ, CLASSIC], ca.finalized
        # The parked PQ poll lets the classical order download first or last.
        assert sorted(ca.downloads) == sorted([PQ, CLASSIC]), ca.downloads
        assert ca.created == [PQ, CLASSIC], ca.created
        assert ca.classic_attempts == 2, ca.classic_attempts
    else:
        assert ca.finalized == [*classics, *([PQ] * pq_expected)], ca.finalized
        assert ca.downloads == [*classics, *([PQ] * pq_expected)], ca.downloads
        assert ca.created == [
            *classics,
            *(
                [PQ]
                * (
                    1
                    if scenario
                    in {
                        "mismatch",
                        "ambiguous-poll-status",
                        "gateway-after-new-order",
                        "lost-new-order-response",
                    }
                    else pq_expected
                )
            ),
        ], ca.created
    count = {
        "bad-nonce": 2,
        "bad-nonce-refresh-failure": 2,
        "mismatch": 1,
        "rejected": 1,
        "ambiguous-type": 2,
        "valid-uri": 1,
        "valid-ipv6": 1,
        "valid-file-uri": 1,
        "plain-description": 1,
        "preallocation-hold": 1,
        "crossed-hold": 5,
        "retry-after-max": 1,
        "order-not-ready": 1,
        "ambiguous-poll-status": 1,
        "gateway-after-new-order": 1,
        "lost-new-order-response": 1,
        "pq-processing": 1,
        "classical-crossed-hold": 1,
        "alpn-crossed-hold": 1,
    }.get(scenario, 0)
    if scenario in {*MALFORMED, "oversized"}:
        count = 1
    assert len(ca.pq_posts) == count, (scenario, len(ca.pq_posts))
    if scenario == "mixed-policy":
        assert ca.pq_names == [], ca.pq_names
    assert all(
        value == hashlib.sha256(chain.read_bytes()).digest()
        for chain, value in hashes.items()
    )
    print(
        f"PASS {scenario}: classical P-384 published once per name, PQ POSTs={count}",
        flush=True,
    )


def main():
    if not __debug__:
        raise SystemExit("fixture requires assertions")
    parser = argparse.ArgumentParser()
    parser.add_argument("nginx", type=lambda arg: str(Path(arg).resolve()))
    parser.add_argument("scenarios", nargs="*")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(
        prefix="pqc-module-order-", dir=os.environ.get("PQC_TMPDIR")
    ) as temp:
        root = Path(temp)
        cert, key = root / "ca.pem", root / "ca.key"
        openssl(
            "req",
            "-new",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            2,
            "-subj",
            "/CN=Loopback CA",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,digitalSignature,keyCertSign,cRLSign",
            "-keyout",
            key,
            "-out",
            cert,
        )
        for scenario in args.scenarios or (
            "baseline",
            "bad-nonce",
            "bad-nonce-refresh-failure",
            "plain-description",
            "valid-uri",
            "valid-ipv6",
            "valid-file-uri",
            "invalid-config-directory",
            "absent",
            "empty",
            "unknown",
            "invalid",
            "duplicate",
            "oversized",
            *MALFORMED,
            "other-ca",
            "off",
            "mismatch",
            "rejected",
            "ambiguous-type",
            "preallocation-hold",
            "crossed-hold",
            "retry-after-max",
            "order-not-ready",
            "ambiguous-poll-status",
            "gateway-after-new-order",
            "lost-new-order-response",
            "pq-processing",
            "classical-crossed-hold",
            "alpn-crossed-hold",
            "alpn-crossed-error",
            "pq-resume-ca-hold",
            "classical-long-hold",
            "classical-download-hold",
            "pq-poll-exhausted",
            "mixed-policy",
            *PQ_REJECTED,
            "pq-mtc",
            *MTC_EXPECT,
            *MTC_CONFIG,
            *ALT_EXPECT,
        ):
            run_case(args.nginx, root, cert, key, scenario)


if __name__ == "__main__":
    main()
