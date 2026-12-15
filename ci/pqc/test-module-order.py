"""Exercise the module's actual account JWS, newOrder and finalize on loopback."""

import argparse
import base64
import datetime
import hashlib
import itertools
import json
import os
import re
import socket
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
STORE_CASES = {
    "pq-store-default",
    "pq-store-certbot",
    "pq-store-unanchored",
    "pq-store-recovery",
    "pq-store-first-crash",
    "pq-store-chain-expiry",
    "pq-store-chain-notyet",
    "pq-store-noreplace",
    "pq-store-noreplace-crash",
    "pq-store-noreplace-race",
    "pq-store-noreplace-cleanup",
    "pq-store-noreplace-cleanup-flush",
}
PQ_VALIDATED = "ML-DSA-65 order validated"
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
    "pq-alt-publish-fail": {},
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
MTC_LANDMARK = {
    "pq-mtc-landmark-good": None,
    "pq-mtc-landmark-other-subtree": "Merkle Tree Certificate subtree is not trusted",
    "pq-mtc-landmark-standalone": None,
}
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
    **MTC_LANDMARK,
}
# Ordinary configuration errors in subtree records.
MTC_BAD_SUBTREE_FIELDS = {
    "mtc-ca-subtrees-other-ca": (0, MTC_OTHER_CA_ID),
    "mtc-ca-subtrees-log-overflow": (1, "65536"),
    "mtc-ca-subtrees-inactive": (2, "1"),
    "mtc-ca-subtrees-format": (4, "bad-base64"),
}
MTC_BAD_SUBTREES = {
    "mtc-ca-subtrees-empty-file",
    "mtc-ca-subtrees-missing-field",
    "mtc-ca-subtrees-missing-lf",
    "mtc-ca-subtrees-mixed-log",
    "mtc-ca-subtrees-unpadded",
    *MTC_BAD_SUBTREE_FIELDS,
}
# autocert_pqc_mtc_ca load failures and their notes. {path} is the anchor.
MTC_CONFIG = {
    "mtc-ca-without-profile": "autocert_pqc_mtc_ca requires autocert_pqc_profile",
    "mtc-ca-unreadable": 'autocert: cannot read the MTC CA anchor "{path}"',
    "mtc-ca-malformed": 'MTC CA anchor "{path}" has a malformed PEM block',
    "mtc-ca-directory": 'MTC CA anchor "{path}" is not a regular file',
    "mtc-ca-fifo": 'MTC CA anchor "{path}" is not a regular file',
    "mtc-ca-not-mtc": 'MTC CA anchor "{path}" block 2 is not an MTC CA certificate',
    "mtc-ca-landmarks-unpaired": "requires landmarks= and subtrees= together",
    "mtc-ca-landmarks-duplicate": 'duplicate or empty parameter "landmarks=',
    "mtc-ca-subtrees-empty": 'duplicate or empty parameter "subtrees="',
    "mtc-ca-landmarks-missing": 'cannot read the MTC landmark file "',
    "mtc-ca-subtrees-directory": 'mtc-subtrees.txt" is not a regular file',
    "mtc-ca-subtrees-oversized": 'mtc-subtrees.txt" is too large',
    "mtc-ca-landmarks-format": 'invalid MTC landmark file "',
    **dict.fromkeys(sorted(MTC_BAD_SUBTREES), 'invalid MTC subtree file "'),
    "mtc-ca-bad-id": 'MTC CA anchor "{path}" holds no valid MTC CA certificate',
    "mtc-ca-read-error": (
        'autocert: cannot read the MTC CA anchor "{path}" (5: Input/output error)'
    ),
    "mtc-ca-grown": 'MTC CA anchor "{path}" grew while it was read',
    "mtc-ca-oversized": 'MTC CA anchor "{path}" is too large',
}
# Only a backend with the MTC API parses the CA ID; others check the shape.
MTC_CONFIG_SHAPE_ONLY = {"mtc-ca-bad-id"}
MTC_LANDMARK_BACKEND = (
    "landmark-relative MTC proofs require a TLS library with the "
    "MTC proof and landmark trust APIs"
)
MTC_LANDMARK_FILES = {
    "mtc-ca-landmarks-missing",
    "mtc-ca-subtrees-directory",
    "mtc-ca-subtrees-oversized",
    "mtc-ca-landmarks-format",
    *MTC_BAD_SUBTREES,
}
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
        landmark=None,
    ):
        """Issue the request's key and extensions with a cosigned or landmark proof."""
        index, end = landmark or (0, 2)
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
            der_uint((MTC_LOG << 48) | index),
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
        sibling = b""
        root = entry
        if end - index == 2:
            sibling = hashlib.sha256(b"\0unrelated log entry").digest()
            root = hashlib.sha256(b"\1" + entry + sibling).digest()
        cosignature = b"" if landmark else self.cosignature(cosigner, root, corrupt)
        proof = (
            u(2, 0)
            + u(6, index)
            + u(6, end)
            + u(2, len(sibling))
            + sibling
            + u(3, len(cosignature))
            + cosignature
        )
        return der_pem(der_seq(tbs, algorithm, der_tlv(3, b"\0" + proof))), root

    def cosignature(self, cosigner, root, corrupt):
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
        return u(1, len(ident)) + ident + u(2, len(signature)) + signature

    def landmark_files(self):
        """Start with a genuine subtree for the certificate at index 2."""
        landmarks = self.path / "mtc-landmarks.txt"
        expiry = int(time.time()) + 86400
        # A landmark covering [0, 3) has subtrees [0, 2) and [2, 3).
        landmarks.write_text(f"1\n3 {expiry}\n0 0\n", encoding="ascii")
        csr, _ = openssl(
            "req",
            "-new",
            "-newkey",
            "ML-DSA-65",
            "-nodes",
            "-keyout",
            self.path / "mtc-other-leaf.key",
            "-subj",
            f"/CN={NAME}",
            "-addext",
            f"subjectAltName=DNS:{NAME}",
            "-outform",
            "DER",
        )
        _, root = self.leaf(csr, landmark=(2, 3))
        self.add_subtree(2, 3, root)

    def add_subtree(self, start, end, root):
        subtrees = self.path / "mtc-subtrees.txt"
        previous = subtrees.read_text(encoding="ascii") if subtrees.exists() else ""
        replacement = subtrees.with_suffix(".new")
        replacement.write_text(
            previous
            + f"{MTC_CA_ID} {MTC_LOG} {start} {end} "
            + f"{base64.b64encode(root).decode('ascii')}\n",
            encoding="ascii",
        )
        replacement.replace(subtrees)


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
            leaf, root = self.mtc.leaf(
                csr,
                cosigner=MTC_OTHER_CA_ID if other else MTC_CA_ID,
                corrupt=scenario == "pq-mtc-corrupt",
                proof_oid=(
                    MTC_PROOF_EXP_OID
                    if scenario == "pq-mtc-good-exp-oid"
                    else MTC_PROOF_OID
                ),
                landmark=(
                    (0, 2)
                    if scenario
                    in {
                        "pq-mtc-landmark-good",
                        "pq-mtc-landmark-other-subtree",
                    }
                    else None
                ),
            )
            if scenario == "pq-mtc-landmark-good":
                self.mtc.add_subtree(0, 2, root)
            return leaf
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
        if scenario in {"pq-store-chain-expiry", "pq-store-chain-notyet"} and pq:
            issuer = self.path / "short-intermediate.pem"
            issuer_key = self.path / "short-intermediate.key"
            if scenario == "pq-store-chain-notyet":
                root_dates, _ = openssl(
                    "x509",
                    "-in",
                    self.cert,
                    "-noout",
                    "-startdate",
                    "-dateopt",
                    "iso_8601",
                )
                root_start = datetime.datetime.fromisoformat(
                    root_dates.decode().strip().split("=", 1)[1].replace("Z", "+00:00")
                )
                validity = [
                    "-not_before",
                    root_start.strftime("%Y%m%d%H%M%SZ"),
                    "-days",
                    2,
                ]
            if not issuer.is_file():
                signing_request = self.path / "short-intermediate.csr"
                extensions_file = self.path / "short-intermediate.ext"
                extensions_file.write_text(
                    "basicConstraints=critical,CA:TRUE\n"
                    "keyUsage=critical,keyCertSign,cRLSign\n"
                )
                openssl(
                    "req",
                    "-new",
                    "-newkey",
                    "ec",
                    "-nodes",
                    "-pkeyopt",
                    "ec_paramgen_curve:P-256",
                    "-subj",
                    "/CN=Short intermediate",
                    "-keyout",
                    issuer_key,
                    "-out",
                    signing_request,
                )
                issuer_start = []
                if scenario == "pq-store-chain-notyet":
                    intermediate_start = root_start + datetime.timedelta(seconds=1)
                    delay = (
                        intermediate_start
                        - datetime.datetime.now(datetime.timezone.utc)
                    ).total_seconds()
                    if delay >= 0:
                        time.sleep(delay + 0.1)
                    issuer_start = [
                        "-not_before",
                        intermediate_start.strftime("%Y%m%d%H%M%SZ"),
                    ]
                openssl(
                    "x509",
                    "-req",
                    "-in",
                    signing_request,
                    "-CA",
                    self.cert,
                    "-CAkey",
                    self.key,
                    "-set_serial",
                    9001,
                    "-days",
                    1,
                    *issuer_start,
                    "-extfile",
                    extensions_file,
                    "-out",
                    issuer,
                )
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
        chain = leaf + issuer.read_bytes()
        if scenario in {"pq-store-chain-expiry", "pq-store-chain-notyet"} and pq:
            chain += self.cert.read_bytes()
        return chain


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
            jwk = meta["jwk"]
            assert set(jwk) == {"kty", "crv", "x", "y"}
            assert (jwk["kty"], jwk["crv"]) == ("EC", "P-384")
            point = b64(jwk["x"]) + b64(jwk["y"])
            assert len(point) == 96
            # DER SubjectPublicKeyInfo header for a P-384 uncompressed point.
            pub = (
                bytes.fromhex("3076301006072a8648ce3d020106052b8104002203620004")
                + point
            )
            if ca.pub.exists():
                assert ca.scenario in STORE_CASES, "one account per directory"
                assert ca.pub.read_bytes() == pub, "restart changed account key"
            else:
                ca.pub.write_bytes(pub)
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
                "approved": (
                    ca.scenario in STORE_CASES
                    and profile == PQ
                    and index > 1
                    and not (ca.scenario == "pq-store-recovery" and index == 1)
                ),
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
            if ca.scenario == "pq-store-recovery" and order["profile"] == PQ:
                self.reply(400, {"status": "valid"})
                return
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
                ca.alt_standalone_first = pq_snapshot(ca.path).is_file()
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
            if variant == 1:
                alternate = ca.issue(index + 100, order["csr"], order["name"], True)
                assert alternate != leaf
                self.reply(200, alternate)
            else:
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
        "pq-mtc-landmark-good": lambda: (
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
    extra = ""
    if scenario == "mtc-ca-landmarks-unpaired":
        extra = " landmarks=mtc-landmarks.txt"
    elif scenario == "mtc-ca-landmarks-duplicate":
        extra = " landmarks=mtc-landmarks.txt landmarks=another.txt"
    elif scenario == "mtc-ca-subtrees-empty":
        extra = " landmarks=mtc-landmarks.txt subtrees="
    elif scenario in MTC_LANDMARK or scenario in MTC_LANDMARK_FILES:
        issuer.landmark_files()
        landmarks = anchor.with_name("mtc-landmarks.txt")
        subtrees = anchor.with_name("mtc-subtrees.txt")
        if scenario == "mtc-ca-landmarks-missing":
            landmarks.unlink()
        elif scenario == "mtc-ca-subtrees-directory":
            subtrees.unlink()
            subtrees.mkdir()
        elif scenario == "mtc-ca-subtrees-oversized":
            os.truncate(subtrees, 1024 * 1024)
        elif scenario == "mtc-ca-landmarks-format":
            landmarks.write_text("invalid\n", encoding="ascii")
        elif scenario == "mtc-ca-subtrees-empty-file":
            subtrees.write_text("", encoding="ascii")
        elif scenario == "mtc-ca-subtrees-missing-field":
            fields = subtrees.read_text(encoding="ascii").split()
            subtrees.write_text(" ".join(fields[:-1]) + "\n", encoding="ascii")
        elif scenario == "mtc-ca-subtrees-missing-lf":
            row = subtrees.read_text(encoding="ascii")
            subtrees.write_text(row.removesuffix("\n"), encoding="ascii")
        elif scenario == "mtc-ca-subtrees-unpadded":
            row = subtrees.read_text(encoding="ascii")
            assert row.endswith("=\n")
            subtrees.write_text(row.removesuffix("=\n") + "\n", encoding="ascii")
        elif scenario == "mtc-ca-subtrees-mixed-log":
            row = subtrees.read_text(encoding="ascii")
            fields = row.split()
            fields[1] = str(MTC_LOG + 1)
            subtrees.write_text(row + " ".join(fields) + "\n", encoding="ascii")
        elif scenario in MTC_BAD_SUBTREE_FIELDS:
            fields = subtrees.read_text(encoding="ascii").split()
            column, value = MTC_BAD_SUBTREE_FIELDS[scenario]
            fields[column] = value
            subtrees.write_text(" ".join(fields) + "\n", encoding="ascii")
        extra = " subtrees=mtc-subtrees.txt landmarks=mtc-landmarks.txt"
    return f"autocert_pqc_mtc_ca {anchor}{extra};"


def check_mtc_config(scenario, nginx_args, log, anchor):
    expected = MTC_CONFIG.get(scenario)
    if mtc_expect() == "fail-open":
        if scenario in MTC_CONFIG_SHAPE_ONLY:
            expected = None
        elif scenario in MTC_LANDMARK or scenario in MTC_LANDMARK_FILES:
            expected = MTC_LANDMARK_BACKEND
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


def pq_snapshot(path):
    return path / "store" / ".pqc" / NAME / "standalone"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def check_pq_snapshot(ca, path, index, trust, anchor, proof="absent"):
    assert path.is_file(), "validated standalone certificate has no private snapshot"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    for directory in (path.parent, path.parent.parent):
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    data = path.read_bytes()
    header, marker, payload = data.partition(b"\n\n")
    assert marker and header.startswith(b"autocert-pq 1\n")
    fields = dict(
        line.split("=", 1) for line in header.decode("ascii").splitlines()[1:]
    )
    chain_len, key_len = map(int, (fields["chain_bytes"], fields["key_bytes"]))
    assert chain_len > 0 and key_len > 0 and len(payload) == chain_len + key_len
    chain, key = payload[:chain_len], payload[chain_len:]
    order = ca.orders[index]
    assert chain == order["leaf"], "snapshot changed the downloaded chain or proof"
    cert_key, _ = openssl("x509", "-pubkey", "-noout", data=chain)
    private_key, _ = openssl("pkey", "-pubout", data=key)
    assert cert_key == private_key, "snapshot private key differs from certificate key"
    dates, _ = openssl("x509", "-noout", "-dates", "-dateopt", "iso_8601", data=chain)
    validity = [
        line.split("=", 1)[1].replace(" ", "T") for line in dates.decode().splitlines()
    ]
    assert [fields["not_before"], fields["not_after"]] == validity
    assert fields["identifier"] == NAME and fields["algorithm"] == "ML-DSA-65"
    assert fields["variant"] == "standalone" and fields["profile"] == PQ
    assert fields["challenge"] == "http-01"
    authorization = (
        "unknown"
        if ca.scenario == "pq-store-recovery" and index == 1
        else "reused"
        if ca.scenario in STORE_CASES and index > 1
        else "fresh"
    )
    assert fields["authorization"] == authorization
    for field, url in (
        ("directory_sha256", ca.base + "/directory"),
        ("order_sha256", ca.base + f"/order/{index}"),
        ("certificate_url_sha256", ca.cert_url(index)),
    ):
        assert fields[field] == sha256(url.encode("ascii")), field
    assert (fields["trust"], fields["proof"], fields["anchor_sha256"]) == (
        trust,
        proof,
        anchor,
    )
    for field, filename in (
        ("landmarks_sha256", "mtc-landmarks.txt"),
        ("subtrees_sha256", "mtc-subtrees.txt"),
    ):
        expected = (
            sha256((ca.path / filename).read_bytes())
            if trust == "mtc" and ca.scenario in MTC_LANDMARK
            else "-"
        )
        assert fields[field] == expected, field
    return sha256(data)


def classical_tls(path, ca, chain):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=str(ca.cert))
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(4)
        conn.connect(str(path))
        with ctx.wrap_socket(conn, server_hostname=NAME) as tls:
            assert tls.getpeercert(binary_form=True) == pem_der(chain), (
                "classical reader did not select its original certificate"
            )


def check_pq_store(path, ca, nginx_args, proc, cleanup):
    snapshot = pq_snapshot(path)
    stage = snapshot.with_name("standalone.tmp")
    config = (path / "nginx.conf").read_text()
    anchored = ca.scenario != "pq-store-unanchored"
    trust = "x509" if anchored else "acme-only"
    anchor = sha256(pem_der(ca.cert.read_bytes())) if anchored else "-"

    def start(label, env=None):
        # Same locked store and CA, independent pid, socket, log and config.
        new_log = path / f"{label}.log"
        new_conf = path / f"{label}.conf"
        new_sock = path / f"{label[:2]}.sock"
        new_conf.write_text(
            config.replace(str(path / "nginx.pid"), str(path / f"{label}.pid"))
            .replace(str(path / "nginx.sock"), str(new_sock))
            .replace(str(path / "error.log"), str(new_log)),
            encoding="ascii",
        )
        child = subprocess.Popen(
            [*nginx_args[:3], "-c", str(new_conf), "-e", str(new_log)],
            env=env,
            stdout=subprocess.DEVNULL,
        )
        cleanup.callback(stop_nginx, child)
        return child, new_log, new_sock

    def wait_log(child, log, message):
        wait_for(
            lambda: log.is_file() and message in log.read_text(),
            child,
            ca,
            log,
            message,
        )

    def verify_publication(child, log, index):
        wait_log(child, log, PQ_VALIDATED)
        return check_pq_snapshot(ca, snapshot, index, trust, anchor)

    prior = verify_publication(proc, path / "error.log", 1)
    assert not stage.exists()
    if ca.scenario in {"pq-store-chain-expiry", "pq-store-chain-notyet"}:
        interposer = path / "standalone-crash.so"
        subprocess.run(
            [
                "cc",
                "-shared",
                "-fPIC",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-o",
                interposer,
                Path(__file__).with_name("standalone-crash.c"),
                "-ldl",
            ],
            check=True,
            timeout=15,
        )
        stop_nginx(proc)
        chain_notyet = ca.scenario == "pq-store-chain-notyet"
        if chain_notyet:
            # A missing classical chain queues exactly one fresh order so the
            # second PQ candidate reaches the post-stage clock boundary.
            (path / "store" / NAME / "fullchain.pem").unlink()
        rejected, rejected_log, _ = start(
            "notyet-chain" if chain_notyet else "expired-chain",
            os.environ
            | {
                "LD_PRELOAD": str(interposer),
                "PQC_FIXTURE_CRASH": "atstart" if chain_notyet else "chainexpire",
            },
        )
        wait_log(rejected, rejected_log, "ML-DSA-65 order failed")
        assert (
            "PQ candidate not currently valid before publication"
            in rejected_log.read_text()
        )
        expected = [CLASSIC, PQ, CLASSIC, PQ] if chain_notyet else [CLASSIC, PQ, PQ]
        assert ca.created == ca.finalized == ca.downloads == expected
        assert sha256(snapshot.read_bytes()) == prior and not stage.exists()
        assert not ca.failures, ca.failures
        reason = "not-yet-valid" if chain_notyet else "expired"
        print(f"PASS {ca.scenario}: {reason} intermediate kept prior snapshot")
        return
    classic = path / "store"
    if ca.scenario == "pq-store-certbot":
        classic /= "live"
    classic /= NAME
    classical_files = {file: sha256(file.read_bytes()) for file in classic.iterdir()}
    expected_files = {"privkey.pem", "fullchain.pem"}
    if ca.scenario == "pq-store-certbot":
        expected_files.update(("cert.pem", "chain.pem"))
    assert {file.name for file in classical_files} == expected_files
    chain = (classic / "fullchain.pem").read_bytes()
    classical_tls(path / "nginx.sock", ca, chain)

    if not anchored:
        assert ca.created == ca.finalized == ca.downloads == [CLASSIC, PQ]
        print(f"PASS {ca.scenario}: standalone publication with ACME-only provenance")
        return

    successor, successor_log, successor_sock = start("successor")
    wait_log(successor, successor_log, "ACME driver lock held by prior generation")
    wait_log(successor, successor_log, "ACME driver relock still held")
    assert ca.created == [CLASSIC, PQ] and sha256(snapshot.read_bytes()) == prior
    assert "acquired driver lock" not in successor_log.read_text()
    if ca.scenario == "pq-store-certbot":
        classical_tls(successor_sock, ca, chain)
    stop_nginx(proc)
    successor_generation = verify_publication(successor, successor_log, 2)
    assert successor_generation != prior and not stage.exists()
    assert "acquired driver lock" in successor_log.read_text()
    classical_tls(successor_sock, ca, chain)
    stop_nginx(successor)
    assert ca.created == ca.finalized == ca.downloads == [CLASSIC, PQ, PQ]

    if ca.scenario == "pq-store-default":
        interposer = path / "standalone-crash.so"
        subprocess.run(
            [
                "cc",
                "-shared",
                "-fPIC",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-o",
                interposer,
                Path(__file__).with_name("standalone-crash.c"),
                "-ldl",
            ],
            check=True,
            timeout=15,
        )
        before, _, _ = start(
            "before",
            os.environ | {"LD_PRELOAD": str(interposer), "PQC_FIXTURE_CRASH": "before"},
        )
        assert before.wait(timeout=15) == 70, "pre-rename boundary was not reached"
        assert sha256(snapshot.read_bytes()) == successor_generation
        assert check_pq_snapshot(ca, stage, 3, trust, anchor) != successor_generation

        after, _, _ = start(
            "after",
            os.environ | {"LD_PRELOAD": str(interposer), "PQC_FIXTURE_CRASH": "after"},
        )
        assert after.wait(timeout=15) == 71, "post-rename boundary was not reached"
        after_generation = check_pq_snapshot(ca, snapshot, 4, trust, anchor)
        assert after_generation != successor_generation and not stage.exists()

        target = path / "reserved-target"
        target.write_bytes(b"fixture data")
        stage.symlink_to(target)
        refusal, refusal_log, _ = start("refusal")
        wait_log(refusal, refusal_log, "publication failed")
        assert 'refusing reserved PQ file "standalone.tmp"' in refusal_log.read_text()
        assert "publication failed" in refusal_log.read_text()
        assert stage.is_symlink() and target.read_bytes() == b"fixture data"
        assert sha256(snapshot.read_bytes()) == after_generation
        assert ca.created == ca.finalized == ca.downloads == [CLASSIC, *([PQ] * 5)]

        stop_nginx(refusal)
        stage.unlink()
        flush, flush_log, _ = start(
            "flush",
            os.environ | {"LD_PRELOAD": str(interposer), "PQC_FIXTURE_CRASH": "flush"},
        )
        wait_log(flush, flush_log, "ML-DSA-65 order failed")
        assert "installed; durability uncertain" in flush_log.read_text()
        flush_generation = check_pq_snapshot(ca, snapshot, 6, trust, anchor)
        assert flush_generation != after_generation and not stage.exists()
        stop_nginx(flush)

        expiry, expiry_log, _ = start(
            "expiry",
            os.environ | {"LD_PRELOAD": str(interposer), "PQC_FIXTURE_CRASH": "expire"},
        )
        wait_log(expiry, expiry_log, "ML-DSA-65 order failed")
        assert (
            "PQ candidate not currently valid before publication"
            in expiry_log.read_text()
        )
        assert "publication failed" in expiry_log.read_text()
        assert sha256(snapshot.read_bytes()) == flush_generation
        assert not stage.exists()
        stop_nginx(expiry)

        notyet, notyet_log, _ = start(
            "notyet",
            os.environ | {"LD_PRELOAD": str(interposer), "PQC_FIXTURE_CRASH": "notyet"},
        )
        wait_log(notyet, notyet_log, "ML-DSA-65 order failed")
        assert (
            "PQ candidate not currently valid before publication"
            in notyet_log.read_text()
        )
        assert "publication failed" in notyet_log.read_text()
        assert sha256(snapshot.read_bytes()) == flush_generation
        assert not stage.exists()
        stop_nginx(notyet)

        atstart, atstart_log, _ = start(
            "atstart",
            os.environ
            | {"LD_PRELOAD": str(interposer), "PQC_FIXTURE_CRASH": "atstart"},
        )
        wait_log(atstart, atstart_log, PQ_VALIDATED)
        assert check_pq_snapshot(ca, snapshot, 9, trust, anchor) != flush_generation
        assert not stage.exists()
        stop_nginx(atstart)
        assert ca.created == ca.finalized == ca.downloads == [CLASSIC, *([PQ] * 9)]

    assert not ca.failures, ca.failures
    assert all(
        sha256(file.read_bytes()) == digest for file, digest in classical_files.items()
    )
    print(
        f"PASS {ca.scenario}: first publish, serialized replacement and classical TLS"
    )
    if ca.scenario == "pq-store-default":
        print(
            "PASS pq-store-default: crash, flush, validity and reserved-path controls"
        )


def check_pq_first_crash(path, ca, nginx_args, proc, cleanup):
    snapshot = pq_snapshot(path)
    stage = snapshot.with_name("standalone.tmp")
    assert proc.wait(timeout=20) == 73, "first-publish stage boundary was not reached"
    assert not snapshot.exists()
    anchor = sha256(pem_der(ca.cert.read_bytes()))
    check_pq_snapshot(ca, stage, 1, "x509", anchor)
    stale_socket = path / "nginx.sock"
    assert stat.S_ISSOCK(stale_socket.lstat().st_mode)
    stale_socket.unlink()
    recovered = subprocess.Popen(nginx_args, stdout=subprocess.DEVNULL)
    cleanup.callback(stop_nginx, recovered)
    log = path / "error.log"
    wait_for(
        lambda: PQ_VALIDATED in log.read_text(),
        recovered,
        ca,
        log,
        "first publication did not recover",
    )
    check_pq_snapshot(ca, snapshot, 2, "x509", anchor)
    assert not stage.exists()
    assert ca.created == ca.finalized == ca.downloads == [CLASSIC, PQ, PQ]
    print("PASS pq-store-first-crash: private stage recovered on first publish")


def check_pq_noreplace(path, ca, nginx_args, proc, cleanup, scenario):
    snapshot = pq_snapshot(path)
    stage = snapshot.with_name("standalone.tmp")
    marker = snapshot.with_name(".fallback-tested")
    anchor = sha256(pem_der(ca.cert.read_bytes()))
    log = path / "error.log"
    if scenario in {
        "pq-store-noreplace-cleanup",
        "pq-store-noreplace-cleanup-flush",
    }:
        wait_for(
            lambda: "ML-DSA-65 order failed" in log.read_text(),
            proc,
            ca,
            log,
            "linked staging cleanup did not fail",
        )
        notes = log.read_text()
        assert "remove linked PQ staging file failed" in notes
        assert "installed; durability uncertain" in notes
        assert "publication failed" not in notes
        assert marker.exists(), "fallback linkat was not called"
        assert snapshot.stat().st_ino == stage.stat().st_ino
        assert snapshot.stat().st_nlink == stage.stat().st_nlink == 2
        assert snapshot.with_name(".post-link-flush").exists(), (
            "live directory was not flushed after cleanup failure"
        )
        assert not snapshot.with_name(".clean-link-flush").exists(), (
            "failed cleanup was reported as clean"
        )
        if scenario == "pq-store-noreplace-cleanup-flush":
            assert "fsync(" in notes, "injected directory flush failure was not logged"
        else:
            assert "fsync(" not in notes, "live directory flush unexpectedly failed"
        check_pq_snapshot(ca, snapshot, 1, "x509", anchor)
        stop_nginx(proc)
        recovered = subprocess.Popen(nginx_args, stdout=subprocess.DEVNULL)
        cleanup.callback(stop_nginx, recovered)
        wait_for(
            lambda: PQ_VALIDATED in log.read_text(),
            recovered,
            ca,
            log,
            "linked first publication did not recover",
        )
        check_pq_snapshot(ca, snapshot, 2, "x509", anchor)
        assert not stage.exists() and snapshot.stat().st_nlink == 1
        assert ca.created == ca.finalized == ca.downloads == [CLASSIC, PQ, PQ]
    elif scenario == "pq-store-noreplace-crash":
        assert proc.wait(timeout=20) == 74, "linked-name crash boundary not reached"
        assert marker.exists(), "fallback linkat was not called"
        assert snapshot.stat().st_ino == stage.stat().st_ino
        assert snapshot.stat().st_nlink == stage.stat().st_nlink == 2
        (path / "nginx.sock").unlink()
        recovered = subprocess.Popen(nginx_args, stdout=subprocess.DEVNULL)
        cleanup.callback(stop_nginx, recovered)
        wait_for(
            lambda: PQ_VALIDATED in log.read_text(),
            recovered,
            ca,
            log,
            "linked first publication did not recover",
        )
        check_pq_snapshot(ca, snapshot, 2, "x509", anchor)
        assert not stage.exists() and snapshot.stat().st_nlink == 1
        assert ca.created == ca.finalized == ca.downloads == [CLASSIC, PQ, PQ]
    elif scenario == "pq-store-noreplace-race":
        wait_for(
            lambda: "publication failed" in log.read_text(),
            proc,
            ca,
            log,
            "raced destination did not refuse publication",
        )
        assert snapshot.read_bytes() == b"sentinel"
        assert marker.exists(), "fallback linkat was not called"
        assert not stage.exists()
        assert ca.created == ca.finalized == ca.downloads == [CLASSIC, PQ]
    else:
        wait_for(
            lambda: PQ_VALIDATED in log.read_text(),
            proc,
            ca,
            log,
            "unsupported rename did not publish",
        )
        check_pq_snapshot(ca, snapshot, 1, "x509", anchor)
        assert marker.exists(), "fallback linkat was not called"
        assert not stage.exists() and snapshot.stat().st_nlink == 1
        assert snapshot.with_name(".clean-link-flush").exists(), (
            "live directory was not flushed after clean fallback cleanup"
        )
        assert not snapshot.with_name(".post-link-flush").exists(), (
            "clean fallback was reported as failed cleanup"
        )
        assert ca.created == ca.finalized == ca.downloads == [CLASSIC, PQ]
    assert not ca.failures, ca.failures
    print(f"PASS {scenario}: no-replace fallback and crash/race controls")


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
    outcome = PQ_VALIDATED if accepted else "ML-DSA-65 order failed"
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
        assert PQ_VALIDATED not in notes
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
    snapshot = pq_snapshot(ca.path)
    if accepted:
        (index,) = (i for i, order in ca.orders.items() if order["profile"] == PQ)
        trust = "mtc" if verify else "acme-only"
        anchor = sha256((ca.path / "mtc-ca.pem").read_bytes()) if verify else "-"
        check_pq_snapshot(
            ca,
            snapshot,
            index,
            trust,
            anchor,
            proof="verified" if verify else "unverified",
        )
    else:
        assert not snapshot.exists(), "rejected download was published"
    assert not ca.failures, ca.failures
    verdict = (
        ("verified" if verify else "accepted with warning") if accepted else "rejected"
    )
    print(f"PASS {scenario}: {verdict}")


def check_pq_alternates(scenario, log, proc, ca, hashes):
    """The standalone candidate stands; each alternate is bounded and isolated."""
    expect = ALT_EXPECT[scenario]
    wait_for(
        lambda: PQ_VALIDATED in log.read_text(),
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
        assert ca.alt_standalone_first, "alternate polled before standalone publication"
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
    (index,) = (i for i, order in ca.orders.items() if order["profile"] == PQ)
    check_pq_snapshot(
        ca,
        pq_snapshot(ca.path),
        index,
        "x509",
        sha256(pem_der(ca.cert.read_bytes())),
    )
    assert not ca.failures, ca.failures
    print(f"PASS {scenario}: alternates {polls}, valid {sorted(expect['valid'])}")


def check_nonce_retry(first, retry, fresh):
    assert retry[1] in fresh and retry[1] != first[1], "retry needs a fresh nonce"
    assert retry[0] == first[0], "badNonce retry changed the signed payload"


# PQC-17b: an existing account.key drives the account. Every JWS is verified
# with the pinned OpenSSL CLI against the key the jwk names.
MLDSA = {
    "mldsa-fixture-selftest": None,
    "mldsa-order": "ML-DSA-65",
    "mldsa-bad-nonce": "ML-DSA-65",
    "mldsa-eab": "ML-DSA-65",
    "mldsa-bad-alg": "ML-DSA-65",
    "mldsa-44": "ML-DSA-44",
    "p384-account": "ES384",
    "p256-account": "ES256",
}
# RFC 9964 s5: ML-DSA-65 public key and signature sizes.
MLDSA65_PUB, MLDSA65_SIG = 1952, 3309
# DER SubjectPublicKeyInfo headers: ML-DSA-65 raw key, uncompressed EC points.
MLDSA65_SPKI = bytes.fromhex("308207b2300b0609608648016503040312038207a100")
EC_JOSE = {
    "ES256": (
        "P-256",
        32,
        "-sha256",
        "3059301306072a8648ce3d020106082a8648ce3d03010703420004",
    ),
    "ES384": (
        "P-384",
        48,
        "-sha384",
        "3076301006072a8648ce3d020106052b8104002203620004",
    ),
}
BAD_ALG = {
    "type": "urn:ietf:params:acme:error:badSignatureAlgorithm",
    "detail": "account key algorithm not accepted",
    "algorithms": ["ES256", "ES384"],
}
EAB_KID = "kid-mldsa-fixture"
# RFC 9964 Appendix A: the all-zero-seed ML-DSA-65 key and its thumbprint.
RFC9964_THUMBPRINT = "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM"


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def canonical_b64(value):
    raw = b64(value)
    assert b64url(raw) == value, "non-canonical base64url"
    return raw


JSON_WS = re.compile(r"[ \t\n\r]*")


def json_member_bytes(doc, name):
    """Return the raw bytes of a unique top-level JSON object member's value."""
    text, dec, seen, found = doc.decode(), json.JSONDecoder(), set(), None
    i = JSON_WS.match(text).end()
    assert text[i] == "{", "not a JSON object"
    i = JSON_WS.match(text, i + 1).end()
    while text[i] != "}":
        key, i = dec.raw_decode(text, i)
        assert key not in seen, f"duplicate {key!r} member"
        seen.add(key)
        i = JSON_WS.match(text, i).end()
        assert text[i] == ":", "malformed JSON member"
        start = JSON_WS.match(text, i + 1).end()
        _, end = dec.raw_decode(text, start)
        if key == name:
            found = text[start:end].encode()
        i = JSON_WS.match(text, end).end()
        if text[i] == ",":
            i = JSON_WS.match(text, i + 1).end()
        else:
            assert text[i] == "}", "malformed JSON object"
    assert found is not None, f"no {name!r} member"
    return found


def jws_key(alg, jwk):
    """Return the SPKI DER for a JOSE alg and public jwk, rejecting mismatches."""
    if alg == "ML-DSA-65":
        assert set(jwk) == {"alg", "kty", "pub"}, f"AKP jwk members {sorted(jwk)}"
        assert (jwk["kty"], jwk["alg"]) == ("AKP", "ML-DSA-65"), jwk
        pub = canonical_b64(jwk["pub"])
        assert len(pub) == MLDSA65_PUB, len(pub)
        return MLDSA65_SPKI + pub
    assert alg in EC_JOSE, f"unexpected JWS alg {alg}"
    crv, size, _, header = EC_JOSE[alg]
    assert set(jwk) == {"kty", "crv", "x", "y"}, f"EC jwk members {sorted(jwk)}"
    assert (jwk["kty"], jwk["crv"]) == ("EC", crv), jwk
    x, y = canonical_b64(jwk["x"]), canonical_b64(jwk["y"])
    assert (len(x), len(y)) == (size, size), (len(x), len(y))
    return bytes.fromhex(header) + x + y


def jwk_thumbprint(jwk):
    """RFC 7638 / RFC 9964 s6: required members in lexicographic order."""
    members = ("alg", "kty", "pub") if jwk["kty"] == "AKP" else ("crv", "kty", "x", "y")
    text = json.dumps({name: jwk[name] for name in members}, separators=(",", ":"))
    return b64url(hashlib.sha256(text.encode()).digest())


def verify_jws(alg, spki, signing_input, signature, path):
    key, data, sig = path / "jws.spki", path / "jws.input", path / "jws.sig"
    key.write_bytes(spki)
    data.write_bytes(signing_input)
    if alg == "ML-DSA-65":
        assert len(signature) == MLDSA65_SIG, len(signature)
        sig.write_bytes(signature)
        openssl(
            "pkeyutl",
            "-verify",
            "-rawin",
            "-pubin",
            "-keyform",
            "DER",
            "-inkey",
            key,
            "-sigfile",
            sig,
            "-in",
            data,
        )
        return
    _, size, digest, _ = EC_JOSE[alg]
    assert len(signature) == 2 * size, len(signature)
    integers = der_int(signature[:size]) + der_int(signature[size:])
    sig.write_bytes(bytes((48, len(integers))) + integers)
    openssl(
        "dgst",
        digest,
        "-keyform",
        "DER",
        "-verify",
        key,
        "-signature",
        sig,
        data=signing_input,
    )


def public_spki(key):
    der, _ = openssl("pkey", "-in", key, "-pubout", "-outform", "DER")
    return der


def plant_account_key(path, ca, alg):
    """Write account.key where the module looks for this CA's account."""
    digest = hashlib.sha256(f"{ca.base}/directory".encode()).hexdigest()[:16]
    directory = path / "store" / "accounts" / digest
    directory.mkdir(parents=True, mode=0o700)
    (path / "store" / "accounts").chmod(0o700)
    key = directory / "account.key"
    if alg in EC_JOSE:
        args = ("-algorithm", "EC", "-pkeyopt", f"ec_paramgen_curve:{EC_JOSE[alg][0]}")
    else:
        args = ("-algorithm", alg)
    pem, _ = openssl("genpkey", *args)
    descriptor = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(pem)
    return key


def fetch_key_authorization(path, token, name):
    import http.client
    import socket

    class UnixHTTP(http.client.HTTPConnection):
        def connect(self):
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(5)
            self.sock.connect(str(path / "http.sock"))

    connection = UnixHTTP(name, timeout=5)
    try:
        connection.request("GET", f"/.well-known/acme-challenge/{token}")
        response = connection.getresponse()
        body = response.read()
    finally:
        connection.close()
    assert response.status == 200, (response.status, body[:200])
    return body.decode("ascii")


class MldsaHandler(Handler):
    def signed(self):
        if self.verified is not None:
            return self.verified
        ca = self.server
        assert self.headers["Content-Type"] == "application/jose+json"
        length = int(self.headers["Content-Length"])
        assert 0 < length < 65536
        env = json.loads(self.rfile.read(length))
        assert set(env) == {"protected", "payload", "signature"}
        self.protected = canonical_b64(env["protected"])
        meta = json.loads(self.protected)
        assert meta["url"] == ca.base + self.path, meta["url"]
        self.signed_url = meta["url"]
        assert meta["nonce"] in ca.nonces, "nonce must be issued and single use"
        ca.nonces.remove(meta["nonce"])
        alg = meta["alg"]
        if self.path == "/account":
            assert set(meta) == {"jwk", "alg", "nonce", "url"}
            account = (alg, meta["jwk"], jws_key(alg, meta["jwk"]))
            assert ca.account in (None, account), "account key changed"
            ca.account = account
        else:
            assert set(meta) == {"kid", "alg", "nonce", "url"}
            assert meta["kid"] == ca.base + "/account-id"
            assert ca.account is not None and alg == ca.account[0], alg
        assert alg == ca.expect_alg, (alg, ca.expect_alg)
        signing_input = f"{env['protected']}.{env['payload']}".encode()
        signature = canonical_b64(env["signature"])
        verify_jws(alg, ca.account[2], signing_input, signature, ca.path)
        ca.verified.append(alg)
        self.verified = canonical_b64(env["payload"]), meta["nonce"]
        return self.verified

    def check_eab(self, data):
        import hmac

        ca = self.server
        eab = data["externalAccountBinding"]
        assert set(eab) == {"protected", "payload", "signature"}, eab
        inner = json.loads(canonical_b64(eab["protected"]))
        assert inner == {"alg": "HS256", "kid": EAB_KID, "url": ca.base + "/account"}
        payload = canonical_b64(eab["payload"])
        assert json.loads(payload) == ca.account[1], "EAB payload is not the jwk"
        jwk = json_member_bytes(self.protected, "jwk")
        assert jwk == payload, "EAB jwk bytes differ"
        mac = hmac.new(
            ca.eab_key,
            f"{eab['protected']}.{eab['payload']}".encode(),
            hashlib.sha256,
        ).digest()
        assert hmac.compare_digest(canonical_b64(eab["signature"]), mac), "EAB MAC"
        ca.eab_checked += 1

    def do_POST(self):
        ca = self.server
        self.verified = None
        payload, nonce = self.signed()
        if self.path == "/account":
            ca.account_posts.append((payload, nonce))
            data = json.loads(payload)
            members = {"termsOfServiceAgreed"}
            if ca.scenario == "mldsa-eab":
                members.add("externalAccountBinding")
                self.check_eab(data)
            assert set(data) == members and data["termsOfServiceAgreed"] is True
            if ca.scenario == "mldsa-bad-alg":
                self.reply(400, BAD_ALG)
                return
            if ca.first_account_error and len(ca.account_posts) == 1:
                self.reply(*ca.first_account_error)
                return
            if ca.scenario == "mldsa-bad-nonce":
                if len(ca.account_posts) == 1:
                    ca.fresh.clear()
                    self.reply(400, BAD_NONCE, fresh=True)
                    return
                check_nonce_retry(ca.account_posts[0], ca.account_posts[-1], ca.fresh)
            self.reply(201, {}, location="/account-id")
            return
        if self.path == "/new-order" and ca.scenario == "mldsa-bad-nonce":
            ca.order_posts.append((payload, nonce))
            if len(ca.order_posts) == 1:
                ca.fresh.clear()
                self.reply(400, BAD_NONCE, fresh=True)
                return
            check_nonce_retry(ca.order_posts[0], ca.order_posts[-1], ca.fresh)
        if self.path.startswith("/challenge/"):
            token = f"token-{self.path.split('/')[-1]}"
            served = fetch_key_authorization(ca.path, token, ca.names[0])
            expected = f"{token}.{jwk_thumbprint(ca.account[1])}"
            assert served == expected, (served, expected)
            ca.key_authorizations.append(served)
        super().do_POST()


class MldsaCA(CA):
    def __init__(self, path, scenario, cert, key, names):
        super().__init__(path, scenario, cert, key, names)
        self.RequestHandlerClass = MldsaHandler
        self.expect_alg = MLDSA[scenario]
        self.account = None
        self.account_posts = []
        self.first_account_error = None
        self.order_posts = []
        self.key_authorizations = []
        self.verified = []
        self.eab_key = os.urandom(32)
        self.eab_checked = 0


def mldsa_selftest(root):
    """Show the fixture's AKP checks reject what they must."""
    path = root / "mldsa-fixture-selftest"
    path.mkdir()
    key = path / "zero-seed.pem"
    pem, _ = openssl(
        "genpkey", "-algorithm", "ML-DSA-65", "-pkeyopt", "hexseed:" + "00" * 32
    )
    key.write_bytes(pem)
    spki = public_spki(key)
    assert spki[: len(MLDSA65_SPKI)] == MLDSA65_SPKI and len(spki) == 22 + MLDSA65_PUB
    jwk = {"alg": "ML-DSA-65", "kty": "AKP", "pub": b64url(spki[len(MLDSA65_SPKI) :])}
    assert jwk["pub"].startswith("QksvJn5Y1bO0"), jwk["pub"][:12]
    assert jwk_thumbprint(jwk) == RFC9964_THUMBPRINT, jwk_thumbprint(jwk)
    assert jws_key("ML-DSA-65", jwk) == spki
    data = path / "input"
    data.write_bytes(b"eyJhbGciOiJNTC1EU0EtNjUifQ.e30")
    signature, _ = openssl("pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", data)
    verify_jws("ML-DSA-65", spki, data.read_bytes(), signature, path)
    ec_key = path / "p256.pem"
    ec_key.write_bytes(
        openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")[0]
    )
    ec_spki = public_spki(ec_key)
    point = ec_spki[-64:]
    ec_jwk = {
        "kty": "EC",
        "crv": "P-256",
        "x": b64url(point[:32]),
        "y": b64url(point[32:]),
    }
    assert jws_key("ES256", ec_jwk) == ec_spki
    spaced = b' { "url" : "u" ,\n "jwk"\t:  {"k": [1, "}"]} , "n":0 } '
    assert json_member_bytes(spaced, "jwk") == b'{"k": [1, "}"]}'
    assert json_member_bytes(b'{"a":{"jwk":1},"jwk":2}', "jwk") == b"2"
    flipped = bytes((signature[0] ^ 1,)) + signature[1:]
    rejected = {
        "jwk with priv": lambda: jws_key(
            "ML-DSA-65", {**jwk, "priv": b64url(bytes(32))}
        ),
        "ES384 header over AKP jwk": lambda: jws_key("ES384", jwk),
        "ES256 header over AKP jwk": lambda: jws_key("ES256", jwk),
        "ML-DSA-65 header over EC jwk": lambda: jws_key("ML-DSA-65", ec_jwk),
        "nested jwk only": lambda: json_member_bytes(b'{"a":{"jwk":1}}', "jwk"),
        "duplicate jwk": lambda: json_member_bytes(b'{"jwk":1,"jwk":1}', "jwk"),
        "EC x/y boundary shifted": lambda: jws_key(
            "ES256", {**ec_jwk, "x": b64url(point[:31]), "y": b64url(point[31:])}
        ),
        "ML-DSA-44 header": lambda: jws_key("ML-DSA-44", {**jwk, "alg": "ML-DSA-44"}),
        "jwk alg ML-DSA-87": lambda: jws_key("ML-DSA-65", {**jwk, "alg": "ML-DSA-87"}),
        "kty EC with AKP members": lambda: jws_key("ML-DSA-65", {**jwk, "kty": "EC"}),
        "pub one byte short": lambda: jws_key(
            "ML-DSA-65", {**jwk, "pub": b64url(spki[len(MLDSA65_SPKI) : -1])}
        ),
        "padded pub": lambda: jws_key("ML-DSA-65", {**jwk, "pub": jwk["pub"] + "="}),
        "padded signature": lambda: canonical_b64(b64url(signature) + "="),
        "short signature": lambda: verify_jws(
            "ML-DSA-65", spki, data.read_bytes(), signature[:-1], path
        ),
        "tampered signature": lambda: verify_jws(
            "ML-DSA-65", spki, data.read_bytes(), flipped, path
        ),
        "tampered input": lambda: verify_jws(
            "ML-DSA-65", spki, data.read_bytes() + b"x", signature, path
        ),
    }
    for name, check in rejected.items():
        try:
            check()
        except (AssertionError, subprocess.CalledProcessError):
            continue
        raise AssertionError(f"fixture accepted {name}")
    print(
        f"PASS mldsa-fixture-selftest: RFC 9964 thumbprint, {len(rejected)} rejections"
    )


def run_mldsa_case(nginx, root, cert, key, scenario):
    if scenario == "mldsa-fixture-selftest":
        mldsa_selftest(root)
        return
    path = root / scenario
    path.mkdir()
    (path / "logs").mkdir()
    (path / "store").mkdir(mode=0o700)
    log = path / "error.log"
    log.touch()
    with ExitStack() as cleanup:
        ca = cleanup.enter_context(
            running_ca(path, scenario, cert, key, (NAME,), factory=MldsaCA)
        )
        account_key = plant_account_key(path, ca, MLDSA[scenario])
        planted = account_key.read_bytes()
        peers = []
        if scenario == "mldsa-bad-alg":
            # Two ordinary failures must arm a kick that revisits every CA.
            for name, status, problem in (
                (OTHER, 503, BAD_ALG),
                (
                    "lookalike.example.test",
                    400,
                    {
                        **BAD_ALG,
                        "type": "urn:ietf:params:fake:error:badSignatureAlgorithm",
                    },
                ),
            ):
                peer = cleanup.enter_context(
                    running_ca(path, "mldsa-order", cert, key, (name,), factory=MldsaCA)
                )
                peer.first_account_error = status, problem
                peer_key = plant_account_key(path, peer, peer.expect_alg)
                peers.append((peer, peer_key, peer_key.read_bytes()))
        peer_servers = "".join(
            f"""
    server {{ listen unix:{path}/nginx.sock ssl; listen unix:{path}/http.sock;
        server_name {peer.names[0]}; autocert on;
        autocert_ca {peer.base}/directory;
        autocert_ca_trusted_certificate {cert};
        autocert_ca_issuance_certificate {cert};
    }}
"""
            for peer, _, _ in peers
        )
        eab = (
            f'autocert_eab_kid "{EAB_KID}";'
            f' autocert_eab_hmac_key "{b64url(ca.eab_key)}";'
            if scenario == "mldsa-eab"
            else ""
        )
        config = path / "nginx.conf"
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
    autocert_ca_issuance_certificate {cert};
    autocert_store_path {path}/store;
    autocert_renew_before 1h;
    autocert_runtime_ttl 1s;
    autocert_profile {CLASSIC};
    {eab}
    server {{ listen unix:{path}/nginx.sock ssl; listen unix:{path}/http.sock;
        server_name {NAME}; autocert on;
    }}
    {peer_servers}
}}
""",
            encoding="ascii",
        )
        proc = subprocess.Popen(
            [nginx, "-p", str(path), "-c", str(config), "-e", str(log)],
            stdout=subprocess.DEVNULL,
        )
        cleanup.callback(stop_nginx, proc)
        check_mldsa_case(scenario, path, log, proc, ca, account_key, peers)
        assert account_key.read_bytes() == planted, "account.key was rewritten"
        assert "generating account key" not in log.read_text()
        assert not ca.failures, ca.failures
    if peers:
        print("PASS bootstrap retry: terminal CA skipped, both retryable CAs issued")
    print(f"PASS {scenario}: {len(ca.verified)} JWS verified, account.key unchanged")


def check_mldsa_case(scenario, path, log, proc, ca, account_key, peers):
    if scenario in {"mldsa-bad-alg", "mldsa-44"}:
        marker = (
            f"ACME account registration failed for {ca.base}/directory"
            if scenario == "mldsa-bad-alg"
            else "autocert: parse account key"
        )
        wait_for(lambda: marker in log.read_text(), proc, ca, log, f"no {marker!r}")
        if peers:
            wait_for(
                lambda: all(
                    (path / "store" / peer.names[0] / "fullchain.pem").is_file()
                    for peer, _, _ in peers
                ),
                proc,
                ca,
                log,
                "the retryable CAs did not recover after the bootstrap kick",
                timeout=45,
            )
            assert (
                log.read_text().count("retrying bootstrap for the dead CA(s)") == 1
            ), "the rejected CA kept the bootstrap timer armed"
            for peer, peer_key, planted in peers:
                assert len(peer.account_posts) == 2, peer.account_posts
                assert peer_key.read_bytes() == planted, (
                    "peer account.key was rewritten"
                )
                assert not peer.failures, peer.failures
        else:
            time.sleep(3)
            assert proc.poll() is None, "nginx exited"
        posts = 1 if scenario == "mldsa-bad-alg" else 0
        assert len(ca.account_posts) == posts, ca.account_posts
        assert ca.created == [], ca.created
        if scenario == "mldsa-bad-alg":
            # The rejected newAccount was signed by the planted key itself.
            assert ca.account[2] == public_spki(account_key)
            notes = [x for x in log.read_text().splitlines() if "newAccount" in x]
            problem = f'newAccount problem type "{BAD_ALG["type"]}"'
            assert any(problem in x for x in notes), notes
        return
    chain = path / "store" / NAME / "fullchain.pem"
    wait_for(chain.is_file, proc, ca, log, f"{NAME} was not published")
    text, _ = openssl("x509", "-in", chain, "-text", "-noout")
    assert b"ASN1 OID: secp384r1" in text
    assert ca.account[2] == public_spki(account_key)
    assert len(ca.account_posts) == (2 if scenario == "mldsa-bad-nonce" else 1)
    assert len(ca.order_posts) == (2 if scenario == "mldsa-bad-nonce" else 0)
    assert ca.created == [CLASSIC] and ca.finalized == [CLASSIC], ca.created
    assert len(ca.key_authorizations) == 1, ca.key_authorizations
    assert ca.eab_checked == (1 if scenario == "mldsa-eab" else 0), ca.eab_checked
    assert set(ca.verified) == {ca.expect_alg} and len(ca.verified) >= 5, ca.verified
    grandfathered = "grandfathered" in log.read_text()
    assert grandfathered == (scenario == "p256-account"), grandfathered


@contextmanager
def running_ca(path, scenario, cert, key, names, factory=None):
    stopping = threading.Event()
    with (factory or CA)(path, scenario, cert, key, names) as ca:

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
    if scenario in MLDSA:
        run_mldsa_case(nginx, root, cert, key, scenario)
        return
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
    unanchored = {"pq-mtc", "pq-store-unanchored", *MTC_EXPECT} - {
        "pq-mtc-good-issuance"
    }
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
    autocert_store_layout {"certbot" if scenario == "pq-store-certbot" else "default"};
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
    if scenario in MTC_CONFIG or (
        scenario in MTC_LANDMARK and mtc_expect() == "fail-open"
    ):
        check_mtc_config(scenario, nginx_args, log, anchor)
        return
    if scenario == "unavailable":
        checked = subprocess.run(
            [*nginx_args, "-t"], capture_output=True, timeout=10, check=True
        )
        notes = checked.stderr.decode() + log.read_text()
        assert "acme=classic(backend-algorithms-unavailable)" in notes, notes
    if scenario == "pq-alt-publish-fail":
        reserved = pq_snapshot(path).with_name("standalone.tmp")
        reserved.parent.parent.mkdir(mode=0o700)
        reserved.parent.mkdir(mode=0o700)
        target = path / "reserved-target"
        target.write_bytes(b"fixture data")
        reserved.symlink_to(target)
    initial_env = None
    if scenario == "pq-store-first-crash" or scenario.startswith("pq-store-noreplace"):
        interposer = path / "standalone-crash.so"
        subprocess.run(
            [
                "cc",
                "-shared",
                "-fPIC",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-o",
                interposer,
                Path(__file__).with_name("standalone-crash.c"),
                "-ldl",
            ],
            check=True,
            timeout=15,
        )
        mode = (
            "stage"
            if scenario == "pq-store-first-crash"
            else scenario.removeprefix("pq-store-")
        )
        initial_env = os.environ | {
            "LD_PRELOAD": str(interposer),
            "PQC_FIXTURE_CRASH": mode,
        }
    proc = subprocess.Popen(nginx_args, env=initial_env, stdout=subprocess.DEVNULL)
    cleanup.callback(stop_nginx, proc)
    if scenario == "pq-store-first-crash":
        check_pq_first_crash(path, ca, nginx_args, proc, cleanup)
        return
    if scenario.startswith("pq-store-noreplace"):
        check_pq_noreplace(path, ca, nginx_args, proc, cleanup, scenario)
        return
    if scenario in STORE_CASES:
        check_pq_store(path, ca, nginx_args, proc, cleanup)
        return
    if scenario == "pq-alt-publish-fail":
        wait_for(
            lambda: "ML-DSA-65 order failed" in log.read_text(),
            proc,
            ca,
            log,
            "standalone publication did not fail",
        )
        assert not pq_snapshot(path).exists()
        assert reserved.is_symlink() and target.read_bytes() == b"fixture data"
        assert not ca.alt_polls, "alternate polled after standalone failure"
        assert 'refusing reserved PQ file "standalone.tmp"' in log.read_text()
        assert "publication failed" in log.read_text()
        print("PASS pq-alt-publish-fail: no alternate poll without publication")
        return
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
            lambda: PQ_VALIDATED in log.read_text(),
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
            lambda: log.read_text().count(PQ_VALIDATED) == pq_expected,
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
            *MLDSA,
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
            "pq-store-default",
            "pq-store-noreplace",
            "pq-store-noreplace-crash",
            "pq-store-noreplace-race",
            "pq-store-noreplace-cleanup",
            "pq-store-noreplace-cleanup-flush",
            "pq-store-certbot",
            "pq-store-unanchored",
            "pq-store-recovery",
            "pq-store-first-crash",
            "pq-store-chain-expiry",
            "pq-store-chain-notyet",
            *PQ_REJECTED,
            "pq-mtc",
            *MTC_EXPECT,
            *MTC_CONFIG,
            *ALT_EXPECT,
        ):
            run_case(args.nginx, root, cert, key, scenario)


if __name__ == "__main__":
    main()
