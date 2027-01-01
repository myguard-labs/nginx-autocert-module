"""Exercise the module's actual account JWS, newOrder and finalize on loopback."""

import argparse
import base64
import contextlib
import datetime
import hashlib
import itertools
import json
import os
import re
import select
import signal
import socket
import ssl
import stat
import subprocess
import tempfile
import threading
import time
import urllib.request
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

NAME = "order.example.test"
OTHER = "other.example.test"
THIRD = "third.example.test"
# The only name of the dead CA of ari-bootstrap-overlap.
DEAD = "dead.example.test"
PQ = "test-mldsa65"
STRICT_ORDER = "pq-strict-order"
LIVE_CHALLENGES = {
    STRICT_ORDER: "tls-alpn-01",
    "auto-tls-alpn-order": "tls-alpn-01",
    "auto-dns-order": "dns-01",
}
# Scenarios whose PQ profile maps to another leaf parameter set than ML-DSA-65.
PQ_LEAF_ALGS = {"pq-order-44": "ML-DSA-44"}
DESCRIPTION = "data:text/plain,Fixture%20ML-DSA-65"
CLASSIC = "test-classic"
# A classical order leaves its slot on a CA wait over 10 s.
CLASSIC_HOLD = 12
CLASSIC_HOLDS = (
    "classical-long-hold",
    "classical-download-hold",
    "classical-long-hold-reload",
)
ALT_STORE_CASES = {"pq-alt-store-default", "pq-alt-store-certbot"}
CERTBOT_CASES = {"pq-store-certbot", "pq-alt-store-certbot"}
STORE_CASES = {
    "pq-cache",
    "pq-select",
    "pq-hot",
    "pq-store-default",
    "pq-store-certbot",
    "pq-store-unanchored",
    "pq-store-recovery",
    "pq-store-first-crash",
    "pq-store-chain-expiry",
    "pq-store-chain-notyet",
    "pq-store-noreplace",
    "pq-store-noreplace-crash",
    "pq-store-noreplace-alt-crash",
    "pq-store-noreplace-race",
    "pq-store-noreplace-cleanup",
    "pq-store-noreplace-cleanup-flush",
} | ALT_STORE_CASES
# PQC-11b: only the first PQ order of this case returns an alternate.
ALT_CRASH = "pq-store-noreplace-alt-crash"
PQ_VALIDATED = "ML-DSA-65 order validated"
# PQC-11c: RFC 9773 renewal hints. SHORT leaves live 600s with the 11a local
# renewal ARI_LEAD seconds away (slack for the restart; at most 20s so a
# GET held past that time stays inside the 30s transport timeout); LONG
# leaves keep the default two-day lifetime.
ARI_LEAD = 20
ARI_SHORT = {
    "ari-late-window-min",
    "ari-404-local",
    "ari-429-hold",
    "ari-5xx-local",
    "ari-serial-order",
    "ari-chain-due-first",
    "ari-fresh-ahead-due",
    "ari-tail-due",
}
# Bad-window cases also use a SHORT leaf: after the hint is discarded the
# local renewal ARI_LEAD seconds away must still happen.
ARI_BAD_WINDOW = {
    "ari-bad-window-past": "window outside the certificate lifetime",
    "ari-bad-window-inverted": "empty or inverted window",
    "ari-bad-window-garbage": "malformed window timestamp",
    "ari-oversize-local": "oversized body",
}
# NGX_AUTOCERT_PQC_UNKNOWN_RETRY in the driver; test builds keep it.
PQC_UNKNOWN_RETRY = 60
ARI_NO_GET = {"ari-absent-no-get", "ari-no-aki-no-get"}
# ari-retry-min: a second name whose PQ orders always fail keeps the sweep
# running after the first name's hinted renewal, on its doubling backoff.
ARI_CASES = (
    ARI_SHORT
    | set(ARI_BAD_WINDOW)
    | ARI_NO_GET
    | {
        "ari-valid-renews-early",
        "ari-retry-min",
        "ari-teardown-inflight",
        "ari-quit-inflight",
        "ari-bootstrap-overlap",
        "ari-same-validity",
        "ari-recheck-error",
        "ari-classical-due",
    }
)
BAD_NONCE = {"type": "urn:ietf:params:acme:error:badNonce"}
BAD_PROFILE = {"type": "urn:ietf:params:acme:error:invalidProfile"}
# badNonce replies whose own Replay-Nonce is absent or not base64url.
ERROR_NONCE_UNUSABLE = {
    "mldsa-bad-nonce-missing": {"nonce_header": False},
    "mldsa-bad-nonce-invalid": {"nonce_value": "bad+"},
}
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
    # A long 503 hold gives up both alternates after the one poll.
    "pq-alt-unavailable-long": {
        "valid": set(),
        "logs": {
            "honouring Retry-After 86400 s": 1,
            "held by the CA longer than 3600 s; abandoned": 2,
            "settled, 0 of 2 valid": 1,
        },
    },
    # A short 503 hold is waited out and the alternate polled again.
    "pq-alt-unavailable-short": {
        "polls": {1: 2, 2: 1},
        "valid": {1, 2},
        "gaps": {1: 2},
        "logs": {
            "re-polling": 1,
            "abandoned": 0,
            "settled, 2 of 2 valid": 1,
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
CLASSIC_REFUSED = ("classical-refused", "classical-refused-first")
# NGX_AUTOCERT_CHAIN_HOLD of src/ngx_autocert_pqdue.h, for one key type.
REFUSED_HOLD = 2 * 86400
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
    # The landmark has expired by download time; the leaf has not. The loader
    # drops the window, so its subtree hash no longer fits and nothing is kept.
    "pq-mtc-landmark-expired": 'invalid MTC subtree file "',
    # It expires after publication: the stored certificate stays.
    "pq-mtc-landmark-expiring": None,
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
# Scenarios that check a failed PQ order once. A slow run can reach the 5s test
# backoff before the check, so the CA records a retry and turns it away.
PQ_FAIL_ONCE = {
    *PQ_REJECTED,
    "ambiguous-poll-status",
    "alpn-crossed-error",
    "pq-alt-publish-fail",
    "pq-poll-exhausted",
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


def der_validity(not_after=None):
    now = time.time()
    return der_seq(
        *(
            der_tlv(0x17, time.strftime("%y%m%d%H%M%SZ", time.gmtime(when)).encode())
            for when in (now - 3600, not_after or now + 2 * 86400)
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
        not_after=None,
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
            der_validity(not_after),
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

    def weak_issuer(self):
        """An intermediate with a 1024-bit key. The leaf is as ordered, but
        SSL_set1_chain() refuses the chain at the default security level.

        OpenSSL 4.2 no longer looks at the signature of a certificate there,
        so a weak or unknown one is refused by older libraries only."""
        issuer, key = self.path / "weak-issuer.pem", self.path / "weak-issuer.key"
        if not issuer.is_file():
            request, extensions = self.path / "weak.csr", self.path / "weak.ext"
            extensions.write_text(
                "basicConstraints=critical,CA:TRUE\n"
                "keyUsage=critical,keyCertSign,cRLSign\n",
                encoding="ascii",
            )
            openssl(
                "req", "-new", "-newkey", "rsa:1024", "-nodes",
                "-subj", "/CN=Weak intermediate", "-keyout", key, "-out", request,
            )  # fmt: skip
            openssl(
                "x509", "-req", "-in", request, "-CA", self.cert, "-CAkey", self.key,
                "-set_serial", 9002, "-days", 2, "-extfile", extensions,
                "-out", issuer,
            )  # fmt: skip
        return issuer, key

    def handle_timeout(self):
        # handle_request() found no connection to accept within its timeout.
        self.idle += 1

    def __init__(self, path, scenario, cert, key, names, *, tls=None):
        super().__init__(("127.0.0.1", 0), Handler)
        self.path = path
        self.scenario = scenario
        self.names = names
        self.cert, self.key = cert, key
        self.base = f"https://127.0.0.1:{self.server_port}"
        self.pub = path / "account.der"
        self.signature = path / "signature.der"
        self.clock = 0
        self.idle = 0
        self.nonces = set()
        self.account_jwk = None
        self.fresh = set()
        self.pq_posts = []
        self.pq_names = []
        self.pq_retries = []
        self.pq_damaged = 0
        self.hold_started = None
        # (order index, time) of each classical order GET.
        self.classic_polls = []
        # Set before a reload: the account registers once more.
        self.account_again = False
        self.pq_started = None
        self.classic_attempts = 0
        self.reused_nonce = False
        self.lost_nonce = None
        self.failed_renonce = False
        self.wire = []
        self.created = []
        self.refuse_pq_orders = False
        self.pq_refused = 0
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
        self.renew_arrivals = []
        self.pq_times = []
        self.renew_not_after = None
        # PQC-11c: renewalInfo GETs as (path, wall time); completion times;
        # issued PQ leaves in order.
        self.ari_gets = []
        self.ari_done = []
        # The directory advertises renewalInfo only once the issuing process
        # is stopped, so a slow fixture never counts a GET from that worker.
        self.ari_open = False
        self.ari_window = None
        # ari-bootstrap-overlap: directory GETs of the second, dead CA.
        self.dir_gets = []
        # Its directory GET with this ordinal is held until ari_release.
        self.dir_hold_at = 0
        self.dir_done = []
        # ari-bootstrap-overlap: one release per renewalInfo GET.
        self.ari_step = [threading.Event() for _ in range(3)]
        self.ari_hold_log = None
        self.ari_hold_end = None
        self.ari_hold_t = None
        # ari-teardown-inflight holds the renewalInfo GET until released.
        self.ari_release = threading.Event()
        # Wall time at which the client closed the held GET connection, and
        # the request (1-based GET ordinal) each close belongs to. ari_alive
        # maps a held request to the wall time of its last poll that still
        # found the connection open.
        self.ari_closed = []
        self.ari_closed_req = []
        self.ari_alive = {}
        # ari-classical-due: (name, wall time) of each classical newOrder.
        self.classic_orders = []
        self.pq_other = []
        self.pq_leaves = []
        self.failures = []
        self.orders = {}
        # Set while check_pq_handover needs order 4's alternate-1 held at
        # 202; the handler only reads it, so it never blocks.
        self.alt1_hold = threading.Event()
        self.mtc = None
        if (
            scenario in MTC_EXPECT
            or scenario in MTC_CONFIG
            or (scenario in ALT_STORE_CASES and mtc_expect() == "verify")
        ):
            self.mtc = MTCIssuer(path)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(*(tls or (cert, key)))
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
            algorithm = PQ_LEAF_ALGS.get(self.scenario, "ML-DSA-65").encode()
            assert b"Public Key Algorithm: " + algorithm in text, text
            assert b"Signature Algorithm: " + algorithm in text, text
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
                        "pq-mtc-landmark-expired",
                        "pq-mtc-landmark-expiring",
                    }
                    else None
                ),
            )
            if scenario in {
                "pq-mtc-landmark-good",
                "pq-mtc-landmark-expired",
                "pq-mtc-landmark-expiring",
            }:
                self.mtc.add_subtree(0, 2, root)
            if scenario == "pq-mtc-landmark-expiring":
                # Live for this download only.
                self.landmark_expiry = int(time.time()) + 5
                self.mtc.path.joinpath("mtc-landmarks.txt").write_text(
                    f"1\n3 {self.landmark_expiry}\n0 0\n", encoding="ascii"
                )
            if scenario == "pq-mtc-landmark-expired":
                # nginx started with a live landmark; it lapses before the
                # download is verified. The leaf stays valid for two days.
                self.mtc.path.joinpath("mtc-landmarks.txt").write_text(
                    f"1\n3 {int(time.time()) - 1}\n0 0\n", encoding="ascii"
                )
            return leaf
        issuer, issuer_key = self.cert, self.key
        validity = ["-days", 1 if scenario == "pq-alt-store-x509" else 2]
        if scenario == "ari-late-window-min" and pq and self.renew_not_after is None:
            # PQC-11c: L = 1200s: W = 400s beats the 300s margin, so the
            # local renewal (notAfter - 400 - jitter) precedes the latest
            # time a hint may pick (notAfter - 300).
            now = int(time.time())
            self.renew_not_after = now + 435 + ARI_LEAD
            validity = [
                "-not_before",
                pq_hot_stamp(now - 765 + ARI_LEAD),
                "-not_after",
                pq_hot_stamp(self.renew_not_after),
            ]
        elif (
            (
                scenario == "pq-renew"
                or scenario in ARI_SHORT
                or scenario in ARI_BAD_WINDOW
            )
            and pq
            and self.renew_not_after is None
            # ari-fresh-ahead-due: NAME is the last name, so only its leaf
            # is short and nothing but its own order is issued after it.
            and (scenario != "ari-fresh-ahead-due" or name == NAME)
            # ari-tail-due: only NAME, the first name, is short.
            and (scenario != "ari-tail-due" or name == NAME)
            # ari-chain-due-first: only NAME is short, and it is issued last
            # (check_ari_chain adds it once the other two are stored).
            and (scenario != "ari-chain-due-first" or name == NAME)
        ):
            # PQC-11a: a 600s lifetime. Its renewal time is the 300s margin
            # before notAfter: 15s from now (pq-renew), ARI_LEAD for PQC-11c.
            lead = 15 if scenario == "pq-renew" else ARI_LEAD
            now = int(time.time())
            self.renew_not_after = now + 300 + lead
            validity = [
                "-not_before",
                pq_hot_stamp(now - 300 + lead),
                "-not_after",
                pq_hot_stamp(self.renew_not_after),
            ]
        if self.scenario == "ari-classical-due" and not pq:
            # (`scenario` is None for a classical order.) Per-name classical
            # lifetimes: with the restart's renew_before
            # (see check_ari_classical) only THIRD ever falls due. A THIRD
            # reissue gets a long lifetime so it is fresh again.
            reissued = sum(1 for ordered, _ in self.classic_orders if ordered == name)
            days = 5 if reissued > 1 else 3 if name == OTHER else 2
            # Backdated: the renewal window is at most a third of the lifetime,
            # which must not cut the renew_before this scenario sets.
            now = int(time.time())
            validity = [
                "-not_before",
                pq_hot_stamp(now - 10 * 86400),
                "-not_after",
                pq_hot_stamp(now + days * 86400),
            ]
        extensions = ["-copy_extensions", "copy"]
        if scenario in ARI_CASES:
            # RFC 9773 CertID needs the AKI keyIdentifier: request it, or
            # (no-aki scenario) explicitly suppress it, never rely on defaults.
            aki = "none" if scenario == "ari-no-aki-no-get" else "keyid"
            (self.path / "aki.ext").write_text(f"authorityKeyIdentifier={aki}\n")
            extensions += ["-extfile", self.path / "aki.ext"]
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
        if not pq and self.scenario in CLASSIC_REFUSED:
            issuer, issuer_key = self.weak_issuer()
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
        if pq and scenario in ARI_CASES:
            self.pq_leaves.append(leaf)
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
        nonce_header=True,
        nonce_value=None,
        error_media="application/problem+json",
    ):
        ca = self.server
        ca.clock += 1
        nonce = b64url(f"loopback-{ca.server_port}-nonce-{ca.clock}".encode())
        sent_nonce = nonce if nonce_value is None else nonce_value
        if nonce_header:
            ca.nonces.add(sent_nonce)
            if fresh:
                ca.fresh.add(sent_nonce)
        body = value if isinstance(value, bytes) else json.dumps(value).encode()
        self.send_response(status)
        if nonce_header:
            self.send_header("Replay-Nonce", sent_nonce)
        if retry_after is not None:
            self.send_header("Retry-After", str(retry_after))
        if status >= 400:
            self.send_header("Content-Type", error_media)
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
        return sent_nonce

    def reply_headers_only(self, status, value, location):
        ca = self.server
        ca.clock += 1
        nonce = b64url(f"loopback-{ca.server_port}-nonce-{ca.clock}".encode())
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
                ca.wire.append(("GET", "/nonce", None))
                self.reply(500, {})
                return
            # A retry takes this nonce only when the error carried none it
            # could use.
            sent = self.reply(204, b"", fresh=ca.scenario in ERROR_NONCE_UNUSABLE)
            ca.wire.append(("GET", "/nonce", sent))
            return
        if self.path.startswith("/renewal-info/"):
            self.renewal_info()
            return
        assert self.path == "/directory", self.path
        if ca.scenario == "ari-dead-ca":
            ca.dir_gets.append(time.time())
            if len(ca.dir_gets) == ca.dir_hold_at:
                self.hold_open(ca.ari_release, 28, 0)
            self.reply(500, {})
            ca.dir_done.append(time.time())
            return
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
        if ca.scenario in EAB_DIRECTORY:
            value["meta"]["externalAccountRequired"] = EAB_DIRECTORY[ca.scenario]
        if (
            ca.scenario in ARI_CASES
            and ca.scenario != "ari-absent-no-get"
            and ca.ari_open
        ):
            value["renewalInfo"] = ca.base + "/renewal-info"
        body = json.dumps(value).encode()
        if ca.scenario == "duplicate":
            body = body.replace(
                b'"test-mldsa65":',
                b'"test-mldsa65": "data:,duplicate", "test-mldsa65":',
            )
        if ca.scenario == "oversized":
            body = body.replace(DESCRIPTION.encode(), b"data:," + b"a" * 2048)
        self.reply(200, body)

    def hold_open(self, release, cap, held):
        """Hold a reply until release, noting in ari_alive when the client's end
        was last seen open, or in ari_closed_req that it closed."""
        ca = self.server
        deadline = time.monotonic() + cap
        while not release.wait(0.05) and time.monotonic() < deadline:
            if held in ca.ari_closed_req:
                continue
            if ari_client_closed(self.connection):
                ca.ari_closed_req.append(held)
            else:
                ca.ari_alive[held] = time.time()

    def renewal_info(self):
        """PQC-11c: the RFC 9773 renewalInfo GET, one mode per scenario."""
        ca = self.server
        ca.ari_gets.append((self.path, time.time()))
        request = len(ca.ari_gets)
        now = int(time.time())
        mode = ca.scenario
        if mode in {"ari-teardown-inflight", "ari-quit-inflight"}:
            # Hold the GET open with no response: the worker is reloaded and
            # quit while its renewalInfo request is in flight.
            # Poll for the client closing its end, so the test can tell a
            # live held GET from one the server merely never answered.
            # Watch until the test releases the CA; the cap only bounds a
            # failed run and exceeds check_ari_teardown's waits (~51s).
            deadline = time.monotonic() + 120
            while time.monotonic() < deadline and not ca.ari_release.is_set():
                if ari_client_closed(self.connection):
                    ca.ari_closed_req.append(request)
                    ca.ari_closed.append(time.time())
                    break
                ca.ari_alive[request] = time.time()
                time.sleep(0.05)
            # the torn-down worker closed the connection
            with contextlib.suppress(OSError):
                self.reply(200, {}, nonce_header=False)
            ca.ari_done.append(time.time())
            return
        if mode in {"ari-chain-due-first", "ari-fresh-ahead-due"}:
            # One GET is held past NAME's local renewal time (its leaf's
            # notAfter - 300), so NAME becomes due while the scan is on
            # another name: OTHER's GET, the first leaf issued in both cases
            # (the scan's second name in the chain case, its first in the
            # fresh-ahead case). Every GET answers 404: no hint, so only the
            # scan order decides what runs next.
            second = "/renewal-info/" + ari_cert_id(ca.pq_leaves[0])
            if self.path == second:
                while time.time() < ca.renew_not_after - 300 + 3:
                    time.sleep(0.1)
                ca.ari_hold_end = time.time()
        if mode == "ari-tail-due" and self.path == (
            "/renewal-info/" + ari_cert_id(ca.pq_leaves[1])
        ):
            # The last GET of the sweep is held past NAME's local renewal
            # time, after the scan has passed NAME.
            while time.time() < ca.renew_not_after - 300 + 3:
                time.sleep(0.1)
            ca.ari_hold_end = time.time()
            ca.ari_hold_t = time.monotonic()
        if mode == "ari-classical-due" and self.path == (
            "/renewal-info/" + ari_cert_id(ca.pq_leaves[0])
        ):
            # Hold the first name's GET (no order starts beside it) until the
            # test has made a classical certificate due; the cap stays under
            # the 30s transport timeout.
            ca.ari_release.wait(timeout=25)
            ca.ari_hold_end = time.time()
        if mode == "ari-classical-due" and self.path == (
            "/renewal-info/" + ari_cert_id(ca.pq_leaves[1])
        ):
            # Hold the second name's GET too: no sweep scans while it is
            # open, so the test takes its counts before the GET ends.
            ca.ari_step[1].wait(timeout=25)
        if mode == "ari-bootstrap-overlap":
            # The test releases each GET; the cap stays under the 30s
            # transport timeout.
            self.hold_open(ca.ari_step[request - 1], 28, request)
        window = (now + 2, now + 4)
        if mode in {
            "ari-valid-renews-early",
            "ari-retry-min",
            "ari-same-validity",
            "ari-recheck-error",
        }:
            # Far enough past the 5s sweep floor that a renewal which does
            # not wait for the window start arrives visibly early.
            window = (now + 12, now + 14)
            ca.ari_window = window
        if mode == "ari-bad-window-past":
            window = (now + 2, now + 3 * PQ_RENEW_DAY)
        elif mode == "ari-bad-window-inverted":
            window = (now + 4, now + 2)
        elif mode in {"ari-late-window-min", "ari-serial-order"}:
            # Valid, inside the lifetime, but after the local renewal time.
            window = (ca.renew_not_after - 200, ca.renew_not_after - 100)
            first = "/renewal-info/" + ari_cert_id(ca.pq_leaves[0])
            if mode == "ari-late-window-min":
                window = (ca.renew_not_after - 320, ca.renew_not_after - 300)
            if mode == "ari-serial-order" and self.path == first:
                # Keep this GET open past the local renewal time T the
                # worker logged, so a scheduler tick sees the due name while
                # this GET is open.
                found = PQ_NOT_DUE.findall((ca.path / "error.log").read_text())
                assert found, "no PQ not-due decision before the GET"
                ca.ari_hold_t = int(found[-1])
                # The test releases it; the cap stays under the 30s
                # transport timeout.
                ca.ari_release.wait(timeout=27)
                ca.ari_hold_log = (ca.path / "error.log").read_text()
                ca.ari_hold_end = time.time()
        body = {
            "suggestedWindow": {
                "start": pq_renew_stamp(window[0]),
                "end": pq_renew_stamp(window[1]),
            }
        }
        if mode == "ari-bad-window-garbage":
            body = {"suggestedWindow": {"start": "tomorrow", "end": "never"}}
        if mode == "ari-oversize-local":
            body["explanationURL"] = "https://ari.example.test/" + "a" * 5000
        if mode in {
            "ari-404-local",
            "ari-chain-due-first",
            "ari-fresh-ahead-due",
            "ari-tail-due",
            "ari-classical-due",
            "ari-bootstrap-overlap",
        }:
            self.reply(
                404,
                {"type": "urn:ietf:params:acme:error:malformed"},
                nonce_header=False,
            )
        elif mode == "ari-429-hold":
            self.reply(429, {}, retry_after=1, nonce_header=False)
        elif mode == "ari-5xx-local":
            self.reply(503, {}, retry_after=2, nonce_header=False)
        else:
            self.reply(200, body, nonce_header=False)
        ca.ari_done.append(time.time())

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
                assert ca.account_again or ca.scenario in {
                    *STORE_CASES,
                    "pq-renew",
                    "pq-renew-multiworker",
                    "pq-store-damaged",
                    *ARI_CASES,
                }, "one account per directory"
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
        if self.path == "/account":
            ca.account_jwk = jwk
        ca.wire.append(("POST", self.path, meta["nonce"]))
        return b64(env["payload"]), meta["nonce"]

    def do_POST(self):
        ca = self.server
        # Decided on arrival, before signed() runs openssl: a request that
        # arrived while refusal was set stays refused even if refusal is
        # lifted before the handler reaches the check below.
        refused_at_arrival = ca.refuse_pq_orders
        # Stamped on arrival too: signed() runs openssl and can take seconds,
        # which must not make an early retry look late to check_pq_backoff.
        arrived = time.time()
        arrived_mono = time.monotonic()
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
                if refused_at_arrival:
                    # Retryable refusal that creates no order and consumes
                    # no index or attempt count (pq_store_due guard).
                    ca.pq_refused += 1
                    self.reply(500, {})
                    return
                if ca.scenario == "ari-retry-min" and name == OTHER:
                    ca.pq_other.append(time.time())
                    self.reply(500, {})
                    return
                if ca.scenario in PQ_FAIL_ONCE and name in ca.pq_names:
                    ca.pq_retries.append(arrived)
                    self.reply(500, {})
                    return
                if ca.scenario == "pq-store-damaged" and name in ca.pq_names:
                    # The damaged file's order, refused twice. All but the
                    # first one follow a failure.
                    ca.pq_damaged += 1
                    if ca.pq_damaged > 1:
                        ca.pq_retries.append(arrived)
                    if ca.pq_damaged <= 2:
                        self.reply(500, {})
                        return
                ca.pq_posts.append((payload, nonce))
                ca.pq_names.append(name)
                ca.pq_times.append(arrived_mono)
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
                    # Without a nonce in the error the retry needs the GET
                    # that fails below.
                    usable = ca.scenario == "bad-nonce"
                    ca.lost_nonce = nonce
                    self.reply(400, BAD_NONCE, fresh=usable, nonce_header=usable)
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
                if ca.scenario == "pq-renew":
                    snapshot = pq_snapshot(ca.path)
                    ca.renew_arrivals.append(
                        (
                            time.time(),
                            sha256(snapshot.read_bytes())
                            if snapshot.exists()
                            else None,
                        )
                    )
                    # One PQ order at a time: each created one has finished.
                    assert ca.downloads.count(PQ) == ca.created.count(PQ), (
                        "PQ renewal overlapped a live PQ order"
                    )
                    if attempt == 2:
                        self.reply(429, {}, retry_after=7)
                        return
                    if attempt == 3:
                        self.reply(500, {})
                        return
                if ca.scenario == "pq-renew-multiworker":
                    # PQC-11 "dubbele timer": the seed order, then one renewal
                    # however many workers see the due snapshot.
                    assert attempt <= 2, (
                        f"duplicate PQ newOrder across workers: {ca.pq_names}"
                    )
                    assert ca.downloads.count(PQ) == ca.created.count(PQ), (
                        "PQ renewal overlapped a live PQ order"
                    )
                if ca.scenario in ARI_CASES:
                    ca.renew_arrivals.append((time.time(), None))
                    assert ca.downloads.count(PQ) == ca.created.count(PQ), (
                        "PQ renewal overlapped a live PQ order"
                    )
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
                ca.classic_orders.append((name, time.time()))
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
            if ca.scenario in LIVE_CHALLENGES:
                ca.orders[index]["token"] = b64url(os.urandom(16))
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
        # RFC 8555 s7.4.2: only a certificate chain is asked for as PEM.
        chain = action == "cert" or action.startswith("alt-")
        assert self.headers["Accept"] == (
            "application/pem-certificate-chain" if chain else "application/json"
        ), (action, self.headers["Accept"])
        index = int(raw)
        order = ca.orders[index]
        live_challenge = LIVE_CHALLENGES.get(ca.scenario)
        token = order.get("token", f"token-{index}")
        if action == "authz":
            assert payload == b""
            name = order["name"]
            wildcard = name.startswith("*.")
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
                    "identifier": {"type": "dns", "value": name.removeprefix("*.")},
                    **({"wildcard": True} if wildcard else {}),
                    "status": (
                        "invalid"
                        if invalid_pq_alpn
                        else "valid"
                        if order["approved"] and not pending_pq_alpn
                        else "pending"
                    ),
                    "challenges": [
                        {
                            "type": live_challenge
                            or (
                                "tls-alpn-01"
                                if ca.scenario
                                in {"alpn-crossed-hold", "alpn-crossed-error"}
                                else "http-01"
                            ),
                            "url": ca.base + f"/challenge/{index}",
                            "token": token,
                            **(
                                {"status": "valid" if order["approved"] else "pending"}
                                if live_challenge
                                else {}
                            ),
                        }
                    ],
                },
            )
        elif action == "challenge":
            assert data == {}
            if live_challenge:
                keyauth = f"{token}.{jwk_thumbprint(ca.account_jwk)}"
                ca.validate_challenge(live_challenge, order["name"], keyauth)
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
            if order["profile"] != PQ:
                ca.classic_polls.append((index, arrived_mono))
            if (
                ca.scenario in {"classical-long-hold", "classical-long-hold-reload"}
                and order["profile"] != PQ
                and ca.hold_started is None
            ):
                ca.hold_started = time.monotonic()
                self.reply(429, {}, retry_after=CLASSIC_HOLD)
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
            assert (
                ca.scenario in ALT_EXPECT
                or ca.scenario in ALT_STORE_CASES
                or ca.scenario == ALT_CRASH
            ) and order["leaf"] is not None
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
            if ca.scenario == "classical-download-hold" and ca.hold_started is None:
                ca.hold_started = ca.download_at
                self.reply(429, {}, retry_after=CLASSIC_HOLD)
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
        if scenario == ALT_CRASH:
            assert index == 1 and variant == 1, (index, variant)
            alternate = ca.issue(
                index + 100, order["csr"], order["name"], True, "pq-alt-store-x509"
            )
            order.setdefault("alternates", {})[variant] = (self.signed_url, alternate)
            self.reply(200, alternate)
        elif scenario in ALT_STORE_CASES:
            assert variant in {1, 2}
            live = pq_snapshot(ca.path)
            if "standalone_at_poll" not in order:
                order["standalone_at_poll"] = sha256(live.read_bytes())
            if index == 1 and variant == 1 and poll == 1:
                assert not alternate_snapshot(ca.path, variant).exists()
                self.reply(202, b"", retry_after=2)
                return
            if index == 3 and variant == 2:
                self.reply(404, {})
                return
            # PQC-11b renewal: a late alternate-1 and a wrong-issuer
            # alternate-2 after the new standalone was published. `poll`
            # counts the variant across orders; this one counts this order.
            polled = order.setdefault("alt_polled", {})
            polled[variant] = polled.get(variant, 0) + 1
            if (
                index == 4
                and variant == 1
                and (polled[variant] == 1 or ca.alt1_hold.is_set())
            ):
                order.setdefault(
                    "alt1_at_wait",
                    sha256(alternate_snapshot(ca.path, 1).read_bytes()),
                )
                self.reply(202, b"", retry_after=4)
                return
            if index == 4 and variant == 2:
                order["alt2_at_poll"] = sha256(
                    alternate_snapshot(ca.path, 2).read_bytes()
                )
                self.reply(
                    200,
                    ca.issue(
                        index + 200,
                        order["csr"],
                        order["name"],
                        True,
                        "pq-anchor-mismatch",
                    ),
                )
                return
            kind = (
                "pq-mtc-good"
                if variant == 1 and ca.mtc is not None
                else "pq-alt-store-x509"
            )
            alternate = ca.issue(
                index + 100 * variant, order["csr"], order["name"], True, kind
            )
            assert alternate != leaf
            order.setdefault("alternates", {})[variant] = (self.signed_url, alternate)
            self.reply(200, alternate)
        elif scenario == "pq-alt-valid":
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
        elif scenario == "pq-alt-unavailable-long":
            self.reply(503, {}, retry_after=86400)
        elif scenario == "pq-alt-unavailable-short":
            if variant == 1 and poll == 1:
                self.reply(503, {}, retry_after=2)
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
    if scenario in ALT_EXPECT or scenario in ALT_STORE_CASES:
        return [("Link", two)]
    if scenario == ALT_CRASH and index == 1:
        return [("Link", f'</alt-1/{index}>;rel="alternate"')]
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


def alternate_snapshot(path, variant):
    return pq_snapshot(path).with_name(f"alternate-{variant}")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def pq_chain_expiry(chain):
    """The earliest notAfter of the stored certificates, in header form."""
    found = []
    for pem in re.findall(
        rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----\n?", chain, re.S
    ):
        dates, _ = openssl(
            "x509", "-noout", "-enddate", "-dateopt", "iso_8601", data=pem
        )
        found.append(dates.decode().strip().split("=", 1)[1].replace(" ", "T"))
    return min(found)


def check_pq_snapshot(
    ca, path, index, trust, anchor, proof="absent", *, alternate=None, strict=False
):
    algorithm = PQ_LEAF_ALGS.get(ca.scenario, "ML-DSA-65")
    assert path.is_file(), f"validated certificate has no private snapshot: {path.name}"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    for directory in (path.parent, path.parent.parent):
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    data = path.read_bytes()
    header, marker, payload = data.partition(b"\n\n")
    version = 3 if strict else 2
    assert marker and re.match(
        rb"autocert-pq %d\ngeneration=[0-9a-f]{32}\n" % version, header
    )
    fields = dict(
        line.split("=", 1) for line in header.decode("ascii").splitlines()[1:]
    )
    chain_len, key_len = map(int, (fields["chain_bytes"], fields["key_bytes"]))
    assert chain_len > 0 and key_len > 0 and len(payload) == chain_len + key_len
    chain, key = payload[:chain_len], payload[chain_len:]
    order = ca.orders[index]
    url, expected_chain = (
        (ca.cert_url(index), order["leaf"])
        if alternate is None
        else order["alternates"][alternate]
    )
    assert chain == expected_chain, "snapshot changed the downloaded chain or proof"
    cert_key, _ = openssl("x509", "-pubkey", "-noout", data=chain)
    private_key, _ = openssl("pkey", "-pubout", data=key)
    assert cert_key == private_key, "snapshot private key differs from certificate key"
    dates, _ = openssl("x509", "-noout", "-dates", "-dateopt", "iso_8601", data=chain)
    validity = [
        line.split("=", 1)[1].replace(" ", "T") for line in dates.decode().splitlines()
    ]
    assert [fields["not_before"], fields["not_after"]] == validity
    assert fields["chain_not_after"] == pq_chain_expiry(chain)
    assert fields["identifier"] == NAME and fields["algorithm"] == algorithm
    expected_variant = (
        "standalone"
        if alternate is None
        else alternate_snapshot(ca.path, alternate).name
    )
    assert fields["variant"] == expected_variant and fields["profile"] == PQ
    assert fields["challenge"] == ("tls-alpn-01" if strict else "http-01")
    assert fields.get("validator") == ("pq-tls-alpn-01" if strict else None)
    authorization = (
        "unknown"
        if ca.scenario == "pq-store-recovery" and index == 1
        else "reused"
        if ca.scenario in STORE_CASES and index > 1
        else "fresh"
    )
    assert fields["authorization"] == authorization
    for field, source_url in (
        ("directory_sha256", ca.base + "/directory"),
        ("order_sha256", ca.base + f"/order/{index}"),
        ("certificate_url_sha256", url),
    ):
        assert fields[field] == sha256(source_url.encode("ascii")), field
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


def unix_listening(path):
    # nginx binds the socket path before listen(): a refused connect is not ready.
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        try:
            probe.connect(str(path))
        except (FileNotFoundError, ConnectionRefusedError):
            return False
    return True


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


def pq_store_due(snapshot, *, expires=None):
    """PQC-11a: age the stored header into its renewal window.

    A new generation no longer re-orders a fresh snapshot; a test that needs
    another PQ order makes the stored one due first. Only the header's
    validity changes (L = 2d + 1h, 1h left, W = 16h20m). Returns the digest.
    """
    now = int(time.time())
    expires = now + 3600 if expires is None else expires
    aged = pq_snapshot_rebuild(
        snapshot.read_bytes(),
        not_before=pq_renew_stamp(now - 2 * PQ_RENEW_DAY),
        not_after=pq_renew_stamp(expires),
        chain_not_after=pq_renew_stamp(expires),
    )
    snapshot.write_bytes(aged)
    return sha256(aged)


def check_pq_order_44(path, ca, proc):
    """PQC-24a: an order for an ML-DSA-44 profile stores and serves a 44 leaf."""
    log = path / "error.log"
    snapshot = pq_snapshot(path)
    wait_for(
        lambda: "ML-DSA-44 order validated" in log.read_text(),
        proc,
        ca,
        log,
        "ML-DSA-44 order was not validated",
    )
    assert not ca.failures, ca.failures
    assert ca.finalized == ca.downloads == [CLASSIC, PQ], ca.finalized
    anchor = sha256(pem_der(ca.cert.read_bytes()))
    check_pq_snapshot(ca, snapshot, 1, "x509", anchor)
    payload = snapshot.read_bytes().partition(b"\n\n")[2]
    text, _ = openssl("x509", "-noout", "-text", data=payload)
    assert b"Public Key Algorithm: ML-DSA-44" in text, text
    leaf = pem_der(ca.orders[1]["leaf"])
    classic = pem_der((path / "store" / NAME / "fullchain.pem").read_bytes())
    sock = path / "nginx.sock"
    # ecdsa_secp256r1_sha256 only covers the issuer's signature on the leaf;
    # the only ML-DSA scheme offered is mldsa44.
    only44 = "mldsa44:ECDSA+SHA256:ECDSA+SHA384"
    pq_select_client(sock, NAME, only44, ca_file=ca.cert)
    assert f'loaded PQ standalone snapshot for "{NAME}"' in log.read_text()
    time.sleep(1.1)
    der, output = pq_select_client(sock, NAME, only44, ca_file=ca.cert)
    assert der == leaf, "ML-DSA-44 client did not get the 44 leaf"
    assert re.search(r"Peer signature type: mldsa44\b", output), output[-1500:]
    only65 = only44.replace("mldsa44", "mldsa65")
    der, output = pq_select_client(sock, NAME, only65, ca_file=ca.cert)
    assert der == classic, "ML-DSA-65 client got the 44 leaf"
    print("PASS pq-order-44: ML-DSA-44 ordered, stored and served")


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
        stop_nginx_checked(proc, ca)
        prior = pq_store_due(snapshot)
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
    if ca.scenario in CERTBOT_CASES:
        classic /= "live"
    classic /= NAME
    classical_files = {file: sha256(file.read_bytes()) for file in classic.iterdir()}
    expected_files = {"privkey.pem", "fullchain.pem"}
    if ca.scenario in CERTBOT_CASES:
        expected_files.update(("cert.pem", "chain.pem"))
    assert {file.name for file in classical_files} == expected_files
    chain = (classic / "fullchain.pem").read_bytes()
    classical_tls(path / "nginx.sock", ca, chain)

    if ca.scenario in ALT_STORE_CASES:
        check_pq_variant_store(
            ca, proc, start, verify_publication, chain, anchor, prior
        )
        assert all(
            sha256(file.read_bytes()) == digest
            for file, digest in classical_files.items()
        )
        return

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
    # The successor polls the lock every 5s, so the header is aged while the
    # old process still holds it; stopping first would race that poll. The old
    # process's sweep re-reads the header on every tick (autocert_runtime_ttl
    # 1s), so it could start order index 2 between aging and its stop. The CA
    # therefore refuses new PQ orders (retryable 500, no index consumed),
    # decided on request arrival, until the old process is gone and the CA has
    # drained every request it accepted earlier. The CA serves one request at
    # a time in FIFO order, so a synchronous probe answered proves an
    # in-flight order from the dead process has finished (and was refused).
    # A successor that reaches the CA before the refusal lifts just backs off
    # and retries.
    created = list(ca.created)
    ca.refuse_pq_orders = True
    pq_store_due(snapshot)
    # The successor is live on this CA: clearing transport errors here could
    # hide one of its failures, so no teardown allowlist.
    stop_nginx(proc)
    drain = ssl.create_default_context()
    drain.check_hostname, drain.verify_mode = False, ssl.CERT_NONE
    try:
        urllib.request.urlopen(ca.base + "/directory", timeout=30, context=drain).read()
    except OSError as exc:
        raise AssertionError(f"CA did not drain accepted requests: {exc}") from exc
    assert ca.created == created, (
        f"old process ordered after the header aged (pq_refused={ca.pq_refused})"
    )
    ca.refuse_pq_orders = False
    successor_generation = verify_publication(successor, successor_log, 2)
    assert successor_generation != prior and not stage.exists()
    assert "acquired driver lock" in successor_log.read_text()
    classical_tls(successor_sock, ca, chain)
    stop_nginx_checked(successor, ca)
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
        successor_generation = pq_store_due(snapshot)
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
        after_generation = pq_store_due(snapshot)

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

        stop_nginx_checked(refusal, ca)
        stage.unlink()
        flush, flush_log, _ = start(
            "flush",
            os.environ | {"LD_PRELOAD": str(interposer), "PQC_FIXTURE_CRASH": "flush"},
        )
        wait_log(flush, flush_log, "ML-DSA-65 order failed")
        assert "installed; durability uncertain" in flush_log.read_text()
        flush_generation = check_pq_snapshot(ca, snapshot, 6, trust, anchor)
        assert flush_generation != after_generation and not stage.exists()
        stop_nginx_checked(flush, ca)
        flush_generation = pq_store_due(snapshot)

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
        stop_nginx_checked(expiry, ca)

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
        stop_nginx_checked(notyet, ca)

        atstart, atstart_log, _ = start(
            "atstart",
            os.environ
            | {"LD_PRELOAD": str(interposer), "PQC_FIXTURE_CRASH": "atstart"},
        )
        wait_log(atstart, atstart_log, PQ_VALIDATED)
        assert check_pq_snapshot(ca, snapshot, 9, trust, anchor) != flush_generation
        assert not stage.exists()
        stop_nginx_checked(atstart, ca)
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


PQ_CACHE_MAX = 1280 + 256 * 1024 + 16 * 1024


def pq_snapshot_rebuild(data, first=None, chain=None, key=None, **fields):
    """Rebuild a standalone snapshot, recounting replaced payloads.

    A replaced chain also gets its expiry, as the publisher writes it: never
    later than the header's leaf date.
    """
    header, _, payload = data.partition(b"\n\n")
    lines = header.decode("ascii").split("\n")
    values = dict(line.split("=", 1) for line in lines[1:])
    old_chain = int(values["chain_bytes"])
    replaced = chain is not None
    chain = payload[:old_chain] if chain is None else chain
    key = payload[old_chain:] if key is None else key
    values |= {"chain_bytes": str(len(chain)), "key_bytes": str(len(key))}
    values |= {name: str(value) for name, value in fields.items()}
    if replaced and "chain_not_after" in values and "chain_not_after" not in fields:
        values["chain_not_after"] = min(pq_chain_expiry(chain), values["not_after"])
    text = "\n".join(
        [first or lines[0], *(f"{name}={value}" for name, value in values.items())]
    )
    return text.encode("ascii") + b"\n\n" + chain + key


def check_pq_cache(path, ca, nginx_args, proc):
    """PQC-10a: a cold cache miss reads the standalone snapshot into a PQ slot."""
    snapshot = pq_snapshot(path)
    anchor = sha256(pem_der(ca.cert.read_bytes()))
    wait_for(
        lambda: PQ_VALIDATED in (path / "error.log").read_text(),
        proc,
        ca,
        path / "error.log",
        "standalone snapshot was not published",
    )
    check_pq_snapshot(ca, snapshot, 1, "x509", anchor)
    stop_nginx_checked(proc, ca)
    valid = snapshot.read_bytes()
    chain = (path / "store" / NAME / "fullchain.pem").read_bytes()
    header, _, payload = valid.partition(b"\n\n")
    chain_len = int(
        dict(line.split("=", 1) for line in header.decode("ascii").split("\n")[1:])[
            "chain_bytes"
        ]
    )
    leaf_pem, key_pem = payload[:chain_len], payload[chain_len:]
    other_key, _ = openssl("genpkey", "-algorithm", "ML-DSA-65")
    expired_key, expired_leaf = path / "expired.key", path / "expired.pem"
    openssl(
        "req",
        "-x509",
        "-newkey",
        "ML-DSA-65",
        "-nodes",
        "-keyout",
        expired_key,
        "-out",
        expired_leaf,
        "-subj",
        f"/CN={NAME}",
        "-addext",
        f"subjectAltName=DNS:{NAME}",
        "-not_before",
        "20200101000000Z",
        "-not_after",
        "20200102000000Z",
    )
    # A serve-only instance: no PQ order, so only the cache touches .pqc.
    config = re.sub(
        r"autocert_pqc_profile [^;]*;", "", (path / "nginx.conf").read_text()
    )
    assert "autocert_pqc" not in config and config.count("autocert on;") == 1
    loaded = f'loaded PQ standalone snapshot for "{NAME}" ({len(valid)} bytes)'
    reading = f'reading PQ standalone snapshot for "{NAME}"'
    ignored = f'ignoring PQ standalone snapshot for "{NAME}": '
    version3 = pq_snapshot_rebuild(
        valid, first="autocert-pq 3", challenge="tls-alpn-01",
        authorization="fresh", validator="pq-tls-alpn-01",
    )  # fmt: skip
    # The format before the generation id and the chain's expiry.
    version1 = re.sub(
        rb"(?m)^(generation|chain_not_after)=.*\n", b"", valid, count=2
    ).replace(b"autocert-pq 2\n", b"autocert-pq 1\n", 1)
    assert version1.startswith(b"autocert-pq 1\nvariant=")
    cases = (
        ("valid", valid, None),
        ("version1", version1, None),
        ("version3", version3, None),
        ("absent", None, None),
        # Appended runs before truncated: without the size equality a short
        # file would slice its key past the read buffer.
        ("appended", valid + b"\n", "byte counts do not match the file size"),
        ("truncated", valid[:-1], "byte counts do not match the file size"),
        (
            "split",
            pq_snapshot_rebuild(
                valid, chain_bytes=len(leaf_pem) + 5, key_bytes=len(key_pem) - 5
            ),
            "malformed certificate chain",
        ),
        (
            "key-pem",
            valid.replace(b"BEGIN PRIVATE", b"BEGIN PRIVATX"),
            "malformed private key",
        ),
        (
            "oversized",
            valid + b"#" * (PQ_CACHE_MAX + 1 - len(valid)),
            "file size out of range",
        ),
        (
            "version",
            pq_snapshot_rebuild(valid, first="autocert-pq 4"),
            "unsupported header version",
        ),
        (
            "empty",
            pq_snapshot_rebuild(valid, directory_sha256=""),
            "malformed header field",
        ),
        (
            "algorithm",
            pq_snapshot_rebuild(valid, algorithm="ML-DSA-45"),
            "unsupported algorithm",
        ),
        (
            "algorithm-key",
            pq_snapshot_rebuild(valid, algorithm="ML-DSA-44"),
            "private key does not match the header algorithm",
        ),
        (
            "identifier",
            pq_snapshot_rebuild(valid, identifier=OTHER),
            "identifier mismatch",
        ),
        (
            "key",
            pq_snapshot_rebuild(valid, key=other_key),
            "private key does not match the leaf",
        ),
        (
            "expired",
            pq_snapshot_rebuild(
                valid, chain=expired_leaf.read_bytes(), key=expired_key.read_bytes()
            ),
            "leaf is not currently valid",
        ),
        ("off", version3, None),
        # One listener, opposite policies: the SNI-selected server decides,
        # not the listener's default server.
        ("shared-off", valid, None),
        ("shared-auto", valid, None),
    )
    policies = {
        "off": ("autocert on; autocert_pqc off;", None),
        "shared-off": ("autocert on; autocert_pqc off;", "autocert on;"),
        "shared-auto": ("autocert on;", "autocert on; autocert_pqc off;"),
    }
    listen = f"    server {{ listen unix:{path}/nginx.sock ssl;"
    assert config.count(listen) == 1
    for label, data, reason in cases:
        if data is None:
            snapshot.unlink()
        else:
            staged = snapshot.with_name("fixture.tmp")
            staged.write_bytes(data)
            staged.chmod(0o600)
            staged.replace(snapshot)
        log = path / f"cache-{label}.log"
        sock = path / f"cache-{label}.sock"
        conf = path / f"cache-{label}.conf"
        policy, default = policies.get(label, ("autocert on;", None))
        shared = config.replace("autocert on;", policy)
        if default is not None:
            shared = shared.replace(
                listen, f'{listen}\n        server_name ""; {default}\n    }}\n{listen}'
            )
        conf.write_text(
            shared.replace(str(path / "nginx.pid"), str(path / f"cache-{label}.pid"))
            .replace(str(path / "nginx.sock"), str(sock))
            .replace(str(path / "error.log"), str(log)),
            encoding="ascii",
        )
        child = subprocess.Popen(
            [*nginx_args[:3], "-c", str(conf), "-e", str(log)],
            stdout=subprocess.DEVNULL,
        )
        try:
            wait_for(
                lambda sock=sock: unix_listening(sock),
                child,
                ca,
                log,
                f"{label}: listener not ready",
            )
            classical_tls(sock, ca, chain)
            wait_for(
                lambda log=log: f'loaded certificate for "{NAME}"' in log.read_text(),
                child,
                ca,
                log,
                f"{label}: classical certificate not loaded",
            )
            assert not ca.failures, ca.failures
        finally:
            stop_nginx(child)
        drain_ca(ca)
        assert_teardown_failures(ca)
        text = log.read_text()
        if label in ("off", "shared-off"):
            assert "reading PQ " not in text, (
                f"{label}: PQ snapshot read under policy off"
            )
            assert ignored not in text and "PQ standalone snapshot" not in text
        else:
            assert text.count(reading) == 1, f"{label}: PQ snapshot read count"
        if label in ("valid", "version1", "version3", "shared-auto"):
            expected = loaded.replace(f"({len(valid)} ", f"({len(data)} ")
            assert expected in text, f"{label}: PQ snapshot not loaded"
        else:
            assert "loaded PQ standalone snapshot" not in text, f"{label}: adopted"
        if label == "absent":
            assert (
                f'no PQ standalone snapshot for "{NAME}"' in text
                and ignored not in text
            )
        if reason is not None:
            assert ignored + reason in text, (
                f"{label}: expected reject {reason!r}: "
                + str([line for line in text.splitlines() if "PQ" in line][-4:])
            )
            assert text.count(ignored) == 1, f"{label}: one reject line"
        print(f"PASS pq-cache {label}: classical leaf served")
    assert ca.created == ca.finalized == ca.downloads == [CLASSIC, PQ]
    assert not ca.failures, ca.failures
    print("PASS pq-cache: cold PQ snapshot load, rejects and per-SNI policy")


PQ_SELECT_SIGALGS = "ECDSA+SHA256:ECDSA+SHA384:rsa_pss_rsae_sha256"


def pq_select_chain(
    path, subject, label, *, san=f"DNS:{NAME}", issuer_key=("ML-DSA-65",), signopts=(),
    via=None, via_signopts=(), key_usage=None,
):  # fmt: skip
    """A self-signed CA and an ML-DSA-65 leaf issued by it, or by an
    intermediate named `via` (written to <label>-int.pem) below that CA."""
    ca_key, ca_pem = path / f"{label}-ca.key", path / f"{label}-ca.pem"
    openssl(
        "req", "-x509", "-newkey", *issuer_key, "-nodes", "-keyout", ca_key,
        "-out", ca_pem, "-subj", f"/CN={subject}", "-days", 1,
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign",
    )  # fmt: skip
    issuer_pem, issuer_priv = ca_pem, ca_key
    if via is not None:
        issuer_pem = path / f"{label}-int.pem"
        issuer_priv = path / f"{label}-int.key"
        csr, ext = path / f"{label}-int.csr", path / f"{label}-int.ext"
        openssl(
            "req", "-new", "-newkey", "ML-DSA-65", "-nodes", "-keyout", issuer_priv,
            "-out", csr, "-subj", f"/CN={via}",
        )  # fmt: skip
        ext.write_text(
            "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n",
            encoding="ascii",
        )
        openssl(
            "x509", "-req", "-in", csr, "-CA", ca_pem, "-CAkey", ca_key,
            "-out", issuer_pem, "-days", 1, "-extfile", ext, "-set_serial", 6,
            *via_signopts,
        )  # fmt: skip
    leaf_key, leaf_csr = path / f"{label}.key", path / f"{label}.csr"
    leaf_pem, ext = path / f"{label}.pem", path / f"{label}.ext"
    openssl(
        "req", "-new", "-newkey", "ML-DSA-65", "-nodes", "-keyout", leaf_key,
        "-out", leaf_csr, "-subj", f"/CN={NAME}",
    )  # fmt: skip
    usage = f"keyUsage={key_usage}\n" if key_usage else ""
    ext.write_text(f"subjectAltName={san}\n{usage}", encoding="ascii")
    openssl(
        "x509", "-req", "-in", leaf_csr, "-CA", issuer_pem, "-CAkey", issuer_priv,
        "-out", leaf_pem, "-days", 1, "-extfile", ext, "-set_serial", 7, *signopts,
    )  # fmt: skip
    return ca_pem, leaf_pem, leaf_key


def pq_select_client(
    sock, name, sigalgs, *, version="-tls1_3", ca_file=None, anchor=None
):
    """One pinned s_client handshake: (first server certificate DER, text).
    With `anchor`, the sent chain must verify for `name` against it alone."""
    cmd = [
        os.environ.get("PQC_OPENSSL", "openssl"), "s_client", "-unix", str(sock),
        "-servername", name, version, "-sigalgs", sigalgs, "-showcerts",
    ]  # fmt: skip
    if ca_file is not None:
        cmd += ["-requestCAfile", str(ca_file)]
    if anchor is not None:
        cmd += [
            "-no-CAfile", "-no-CApath", "-no-CAstore", "-verifyCAfile", str(anchor),
            "-verify_return_error", "-verify_hostname", name,
        ]  # fmt: skip
    done = subprocess.run(cmd, input=b"", capture_output=True, timeout=10, check=False)
    text = (done.stdout + done.stderr).decode("utf-8", "replace")
    assert done.returncode == 0, f"s_client rc={done.returncode}: {text[-1500:]}"
    return pem_der(done.stdout), text


def pq_sent_chain(text):
    """Every certificate of the -showcerts list, in wire order, as DER."""
    listing = text.split("Certificate chain\n", 1)[1].split("\n---\n", 1)[0]
    blocks = re.findall(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", listing, re.DOTALL
    )
    return [pem_der(block.encode("ascii")) for block in blocks]


def spki_sha256(cert_pem=None, key_pem=None):
    if cert_pem is not None:
        pub, _ = openssl("x509", "-pubkey", "-noout", data=cert_pem)
    else:
        pub, _ = openssl("pkey", "-pubout", data=key_pem)
    der, _ = openssl("pkey", "-pubin", "-outform", "DER", data=pub)
    return sha256(der)


def pq_tai_chain(path, leaf, tai):
    chain = path / "tai-chain.pem"
    chain.write_bytes(leaf)
    decorated, _ = openssl("generate_tai_chain", "-chain", chain, "-oid", tai)
    return decorated


def pq_tai_publish(snapshot, target, chain, key, **fields):
    staged = target.with_name("tai-stage.tmp")
    staged.write_bytes(pq_snapshot_rebuild(snapshot, chain=chain, key=key, **fields))
    staged.chmod(0o600)
    staged.replace(target)


class PQLandmarkFixture:
    def __init__(self, path, snapshot):
        self.path = path
        self.snapshot = snapshot
        self.issuer = MTCIssuer(path)
        self.anchor = path / "tai-mtc-ca.pem"
        self.anchor.write_bytes(self.issuer.anchor())
        self.landmarks = path / "tai-landmarks.txt"
        self.landmarks.write_text(
            f"1\n3 {int(time.time()) + 600}\n0 0\n", encoding="ascii"
        )

    def publish(self, variant, tai, *, not_after=None, algorithm="ML-DSA-65"):
        key = self.path / f"tai-{variant}.key"
        csr, _ = openssl(
            "req", "-new", "-newkey", algorithm, "-nodes", "-keyout", key,
            "-subj", f"/CN={NAME}", "-addext", f"subjectAltName=DNS:{NAME}",
            "-outform", "DER",
        )  # fmt: skip
        leaf, root = self.issuer.leaf(csr, landmark=(2, 3), not_after=not_after)
        cert = self.path / f"tai-{variant}.pem"
        cert.write_bytes(leaf)
        subtrees = self.path / f"tai-{variant}-subtrees.txt"
        subtrees.write_text(
            f"{MTC_CA_ID} {MTC_LOG} 2 3 {base64.b64encode(root).decode('ascii')}\n",
            encoding="ascii",
        )
        pq_tai_publish(
            self.snapshot, alternate_snapshot(self.path, variant),
            pq_tai_chain(self.path, leaf, tai), key.read_bytes(),
            variant=f"alternate-{variant}", algorithm=algorithm,
            trust="mtc", proof="verified",
            anchor_sha256=sha256(pem_der(self.anchor.read_bytes())),
            landmarks_sha256=sha256(self.landmarks.read_bytes()),
            subtrees_sha256=sha256(subtrees.read_bytes()),
        )  # fmt: skip
        return cert, subtrees

    def trust(self, subtrees):
        return (
            "-mtc_cas", str(self.anchor), "-mtc_landmarks",
            f"{MTC_CA_ID}:{MTC_LOG}:{self.landmarks}", "-mtc_subtrees", str(subtrees),
        )  # fmt: skip


def check_pq_tai(
    path, sock, off_sock, log, ca, proc, snapshot, standalone, classic, other
):
    """Run only with the registered shared package server and pinned test CLI."""
    issuer_pem, leaf_pem, leaf_key = standalone
    trusted = path / "tai-trusted.pem"
    trusted.write_bytes(ca.cert.read_bytes() + issuer_pem.read_bytes() + der_pem(other))

    fixture = PQLandmarkFixture(path, snapshot)
    landmark_tai = f"{MTC_CA_ID}.1.{MTC_LOG}.3"
    standalone_tai = "32473.2"

    def decorate(leaf, tai):
        return pq_tai_chain(path, leaf, tai)

    def publish(target, chain, key, **fields):
        pq_tai_publish(snapshot, target, chain, key, **fields)

    def client(
        label,
        expected,
        *args,
        variant=None,
        name=NAME,
        listener=sock,
        signature="ecdsa_secp384r1_sha384",
        bad_proof=False,
        offered_sigalgs=None,
        expected_intermediates=None,
    ):
        cmd = [
            os.environ["PQC_OPENSSL"], "s_client", "-unix", str(listener),
            "-tls1_3", "-showcerts", "-verify_return_error",
            "-verify_hostname", name or NAME, "-CAfile", str(trusted), "-no-CApath",
            "-no-CAstore", "-sigalgs", f"mldsa65:{PQ_SELECT_SIGALGS}", *args,
        ]  # fmt: skip
        cmd += ["-noservername"] if name is None else ["-servername", name]
        before = None
        if variant is not None:
            before = tls_variants(path)
        result = subprocess.run(
            cmd, input=b"", capture_output=True, timeout=10, check=False
        )
        notes = (result.stdout + result.stderr).decode("utf-8", "replace")
        if bad_proof:
            assert result.returncode != 0 and "Verify return code: 110 " in notes, notes
            print(f"PASS pq-tai {label}: verify=110")
            return
        assert result.returncode == 0, f"{label}: {notes}"
        if offered_sigalgs is not None:
            hello = notes.split("ClientHello,", 1)[1].split("Received Record", 1)[0]
            assert "extension_type=signature_algorithms_cert(50)" not in hello, hello
            sigalgs = hello.split("extension_type=signature_algorithms(13)", 1)[
                1
            ].split("extension_type=", 1)[0]
            assert "(0x0905)" in sigalgs, sigalgs  # mldsa65 (CertificateVerify)
            for scheme, offered in offered_sigalgs.items():
                assert (f"(0x{scheme:04x})" in sigalgs) == offered, sigalgs
        observed = sha256(pem_der(result.stdout))
        assert observed == sha256(expected), (
            f"{label}: unexpected leaf SHA-256 {observed}, expected {sha256(expected)}"
            f"\n{notes[-1000:]}\n{log.read_text()[-4500:]}"
        )
        if expected_intermediates is not None:
            _, _, transmitted = result.stdout.partition(b"\nCertificate chain\n")
            chain = re.findall(
                rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
                transmitted.partition(b"\n---\n")[0],
                re.DOTALL,
            )
            assert [pem_der(cert) for cert in chain[1:]] == [
                pem_der(cert.read_bytes()) for cert in expected_intermediates
            ], label
        assert "Verify return code: 0 (ok)" in notes, notes
        assert f"Peer signature type: {signature}" in notes, notes
        if before is not None:
            expected_variants = {**before, variant: before[variant] + 1}

            def variant_recorded():
                # The client can exit before nginx processes TLS Finished.
                actual = tls_variants(path)
                if actual == before:
                    return False
                assert actual == expected_variants, (
                    f"{label}: served variant {actual}, want {expected_variants}"
                )
                return True

            wait_for(
                variant_recorded, proc, ca, log,
                f"{label}: served variant {variant} was not recorded",
            )  # fmt: skip
        print(
            f"PASS pq-tai {label}: leaf SHA-256={observed}, verify=0, sig={signature}"
        )

    landmark_leaf, subtrees = fixture.publish(1, landmark_tai)
    landmark_der = pem_der(landmark_leaf.read_bytes())
    standalone_der = pem_der(leaf_pem.read_bytes())
    publish(
        pq_snapshot(path), decorate(leaf_pem.read_bytes(), standalone_tai),
        leaf_key.read_bytes(), trust="x509", proof="absent",
        anchor_sha256=sha256(pem_der(issuer_pem.read_bytes())),
    )  # fmt: skip
    time.sleep(1.1)
    client(
        "matching-landmark",
        landmark_der,
        "-request-tais",
        landmark_tai,
        *fixture.trust(subtrees),
        variant="alternate-1",
        signature="mldsa65",
    )
    client(
        "TAI-standalone",
        standalone_der,
        "-request-tais",
        standalone_tai,
        variant="standalone",
        signature="mldsa65",
    )
    client(
        "landmark-preferred",
        landmark_der,
        "-request-tais",
        f"{standalone_tai},{landmark_tai}",
        *fixture.trust(subtrees),
        variant="alternate-1",
        signature="mldsa65",
    )
    # Retained generations can carry different levels in independent slots.
    weak_leaf, weak_subtrees = fixture.publish(1, landmark_tai, algorithm="ML-DSA-44")
    weak_der = pem_der(weak_leaf.read_bytes())
    time.sleep(1.1)
    client(
        "mixed-level-strongest", standalone_der,
        "-request-tais", f"{landmark_tai},{standalone_tai}",
        *fixture.trust(weak_subtrees),
        "-sigalgs", f"mldsa44:mldsa65:{PQ_SELECT_SIGALGS}",
        variant="standalone", signature="mldsa65",
    )  # fmt: skip
    client(
        "mixed-level-issuer-over-weak-tai", standalone_der,
        "-request-tais", landmark_tai,
        *fixture.trust(weak_subtrees),
        "-requestCAfile", str(issuer_pem),
        "-sigalgs", f"mldsa44:mldsa65:{PQ_SELECT_SIGALGS}",
        variant="standalone", signature="mldsa65",
    )  # fmt: skip
    client(
        "mixed-level-44-fallback", weak_der,
        "-request-tais", f"{landmark_tai},{standalone_tai}",
        *fixture.trust(weak_subtrees),
        "-sigalgs", f"mldsa44:{PQ_SELECT_SIGALGS}",
        variant="alternate-1", signature="mldsa44",
    )  # fmt: skip
    landmark_leaf, subtrees = fixture.publish(1, landmark_tai)
    landmark_der = pem_der(landmark_leaf.read_bytes())
    time.sleep(1.1)
    client("no-TAI", classic, variant="classical")
    client("unmatched-TAI", classic, "-request-tais", "32473.3", variant="classical")
    client(
        "unmatched-TAI-issuer-fallback",
        standalone_der,
        "-request-tais",
        "32473.3",
        "-requestCAfile",
        str(issuer_pem),
        variant="standalone",
        signature="mldsa65",
    )
    client(
        "classic-only",
        classic,
        "-request-tais",
        landmark_tai,
        *fixture.trust(subtrees),
        "-sigalgs",
        PQ_SELECT_SIGALGS,
    )
    client(
        "same-context-neighbor",
        other,
        "-request-tais",
        landmark_tai,
        *fixture.trust(subtrees),
        name=OTHER,
        signature="ecdsa_secp256r1_sha256",
    )
    client(
        "no-SNI",
        classic,
        "-request-tais",
        landmark_tai,
        *fixture.trust(subtrees),
        name=None,
    )
    client(
        "off-policy",
        classic,
        "-request-tais",
        landmark_tai,
        *fixture.trust(subtrees),
        listener=off_sock,
    )

    # A different valid local fixture leaf has another proof for the same
    # log/index; its subtree cannot verify the selected landmark credential.
    expires = int(time.time()) + 10
    short_tai = f"{MTC_CA_ID}.1.{MTC_LOG}.4"
    short_leaf, other_subtrees = fixture.publish(2, short_tai, not_after=expires)
    short_der = pem_der(short_leaf.read_bytes())
    client(
        "wrong-proof",
        None,
        "-request-tais",
        landmark_tai,
        *fixture.trust(other_subtrees),
        bad_proof=True,
    )
    time.sleep(1.1)
    client(
        "before-expiry",
        short_der,
        "-request-tais",
        short_tai,
        *fixture.trust(other_subtrees),
        signature="mldsa65",
    )
    time.sleep(max(0, expires + 0.1 - time.time()))
    client(
        "expired-alternate",
        classic,
        "-request-tais",
        short_tai,
        *fixture.trust(other_subtrees),
    )
    assert f'purged expired PQ alternate-2 snapshot for "{NAME}"' in log.read_text()

    # Keep the CertificateVerify offer constant while changing the offer that
    # covers the leaf's issuer signature when signature_algorithms_cert is absent.
    root, signed, pq_key = pq_select_chain(
        path, "PQS Ed25519 Issuer", "ed25519-issuer", issuer_key=("ED25519",),
    )  # fmt: skip
    openssl(
        "verify",
        "-purpose",
        "sslserver",
        "-verify_hostname",
        NAME,
        "-CAfile",
        root,
        signed,
    )
    cert_text, _ = openssl("x509", "-noout", "-text", "-in", signed)
    assert b"Signature Algorithm: ED25519" in cert_text, cert_text
    trusted.write_bytes(trusted.read_bytes() + root.read_bytes())
    publish(
        pq_snapshot(path), decorate(signed.read_bytes(), standalone_tai),
        pq_key.read_bytes(), trust="x509", proof="absent",
        anchor_sha256=sha256(pem_der(root.read_bytes())),
    )  # fmt: skip
    time.sleep(1.1)
    base_sigalgs = f"mldsa65:{PQ_SELECT_SIGALGS}"
    client(
        "issuer-compatible", pem_der(signed.read_bytes()), "-trace",
        "-request-tais", standalone_tai,
        "-sigalgs", base_sigalgs + ":ed25519",
        signature="mldsa65", offered_sigalgs={0x0807: True},
    )  # fmt: skip
    client(
        "issuer-unoffered", classic, "-trace", "-request-tais", standalone_tai,
        "-sigalgs", base_sigalgs, offered_sigalgs={0x0807: False},
    )  # fmt: skip
    client(
        "issuer-unoffered-with-ca-name", classic, "-trace",
        "-request-tais", standalone_tai, "-requestCAfile", str(root),
        "-sigalgs", base_sigalgs, offered_sigalgs={0x0807: False},
    )  # fmt: skip

    # A P-256 intermediate signs the same ML-DSA leaf with each digest. Both
    # signatures are valid X.509, but the TLS P-384+SHA384 offer covers only
    # that curve, while P-256+SHA256 cannot cover a SHA384 signature.
    pss_ca, pss_leaf, pss_key = pq_select_chain(
        path, "PQS RSA Issuer", "pss-issuer", issuer_key=("rsa:2048",),
        signopts=("-sha256", "-sigopt", "rsa_padding_mode:pss",
                  "-sigopt", "rsa_pss_saltlen:digest"),
    )  # fmt: skip
    rsa_key = path / "pss-issuer-ca.key"
    trust_bundle = trusted.read_bytes() + pss_ca.read_bytes()
    trusted.write_bytes(trust_bundle)
    curve_sigalgs = base_sigalgs + ":rsa_pkcs1_sha256"
    schemes = {0x0401: True, 0x0403: True, 0x0503: True}
    ext = path / "curve-ca.ext"
    ext.write_text(
        "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n",
        encoding="ascii",
    )

    def ec_request(label):
        csr, key = path / f"{label}.csr", path / f"{label}.key"
        openssl(
            "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", key, "-out", csr, "-subj", f"/CN={label}",
        )  # fmt: skip
        return csr, key

    def issue_ca(label, csr, parent, parent_key, serial, *sigopts):
        cert = path / f"{label}.pem"
        openssl(
            "x509", "-req", "-in", csr, "-CA", parent, "-CAkey", parent_key,
            "-out", cert, "-days", 1, "-extfile", ext, "-set_serial", serial,
            *sigopts,
        )  # fmt: skip
        return cert

    ec_csr, ec_key = ec_request("curve-ca")
    ec_ca = issue_ca("curve-ca", ec_csr, pss_ca, rsa_key, 10, "-sha256")

    def verify_curve_path(leaf, intermediates, anchor=pss_ca):
        chain = path / "curve-path.pem"
        chain.write_bytes(b"".join(cert.read_bytes() for cert in intermediates))
        openssl(
            "verify", "-purpose", "sslserver", "-verify_hostname", NAME, "-CAfile",
            anchor, "-untrusted", chain, leaf,
        )  # fmt: skip

    def publish_curve_leaf(leaf, intermediates=(), anchor=pss_ca):
        chain = leaf.read_bytes() + b"".join(
            cert.read_bytes() for cert in intermediates
        )
        publish(
            pq_snapshot(path), decorate(chain, standalone_tai), pq_key.read_bytes(),
            trust="x509", proof="absent",
            anchor_sha256=sha256(pem_der(anchor.read_bytes())),
        )  # fmt: skip
        time.sleep(1.1)

    def signed_by_curve(digest, serial):
        leaf = path / f"curve-{digest}.pem"
        openssl(
            "x509", "-req", "-in", path / "ed25519-issuer.csr",
            "-CA", ec_ca, "-CAkey", ec_key, f"-{digest}", "-set_serial", serial,
            "-extfile", path / "ed25519-issuer.ext", "-days", 1, "-out", leaf,
        )  # fmt: skip
        verify_curve_path(leaf, (ec_ca,))
        return leaf

    matching = signed_by_curve("sha256", 2)
    expected = pem_der(matching.read_bytes())
    publish_curve_leaf(matching, (ec_ca,))
    client(
        "issuer-curve-matching", expected, "-trace", "-request-tais", standalone_tai,
        "-sigalgs", curve_sigalgs, signature="mldsa65", offered_sigalgs=schemes,
    )  # fmt: skip
    publish_curve_leaf(signed_by_curve("sha384", 3), (ec_ca,))
    client(
        "issuer-curve-mismatched", classic, "-trace", "-request-tais", standalone_tai,
        "-sigalgs", curve_sigalgs, offered_sigalgs=schemes,
    )  # fmt: skip
    trusted.write_bytes(trust_bundle + ec_ca.read_bytes())
    publish_curve_leaf(matching)
    client(
        "issuer-curve-missing", classic, "-trace", "-request-tais", standalone_tai,
        "-sigalgs", curve_sigalgs, offered_sigalgs=schemes,
    )  # fmt: skip
    trusted.write_bytes(trust_bundle)

    # Keep the leaf and its exact scheme fixed while varying the certificate
    # signature of the immediate issuer. The RSA trust anchor stays off wire.
    parent_csr, parent_key = ec_request("curve-parent")
    parent = issue_ca("curve-parent", parent_csr, pss_ca, rsa_key, 11, "-sha256")
    exact = issue_ca("intermediate-exact", ec_csr, parent, parent_key, 12, "-sha256")
    wrong = issue_ca("intermediate-mismatch", ec_csr, parent, parent_key, 13, "-sha384")
    for label, immediate, leaf, intermediates, sig in (
        ("intermediate-curve-matching", exact, expected, (exact, parent), "mldsa65"),
        (
            "intermediate-curve-mismatched",
            wrong,
            classic,
            None,
            "ecdsa_secp384r1_sha384",
        ),
    ):
        verify_curve_path(matching, (immediate, parent))
        publish_curve_leaf(matching, (immediate, parent))
        client(
            label, leaf, "-trace", "-request-tais", standalone_tai,
            "-sigalgs", curve_sigalgs, offered_sigalgs=schemes,
            signature=sig, expected_intermediates=intermediates,
        )  # fmt: skip

    trusted.write_bytes(trust_bundle + parent.read_bytes())
    publish_curve_leaf(matching, (exact,))
    client(
        "intermediate-issuer-curve-missing", classic, "-trace", "-request-tais",
        standalone_tai, "-sigalgs", curve_sigalgs, offered_sigalgs=schemes,
    )  # fmt: skip
    trusted.write_bytes(trust_bundle)

    pure = issue_ca(
        "intermediate-ed25519", ec_csr, root, path / "ed25519-issuer-ca.key", 14
    )
    verify_curve_path(matching, (pure,), root)
    publish_curve_leaf(matching, (pure,), root)
    client(
        "intermediate-ed25519-matching", expected, "-trace",
        "-request-tais", standalone_tai,
        "-sigalgs", base_sigalgs + ":ed25519", signature="mldsa65",
        offered_sigalgs={0x0807: True}, expected_intermediates=(pure,),
    )  # fmt: skip
    client(
        "intermediate-ed25519-unoffered", classic, "-trace",
        "-request-tais", standalone_tai,
        "-sigalgs", base_sigalgs, offered_sigalgs={0x0807: False},
    )  # fmt: skip

    openssl("verify", "-CAfile", pss_ca, pss_leaf)
    publish(
        pq_snapshot(path), decorate(pss_leaf.read_bytes(), standalone_tai),
        pss_key.read_bytes(), trust="x509", proof="absent",
        anchor_sha256=sha256(pem_der(pss_ca.read_bytes())),
    )  # fmt: skip
    time.sleep(1.1)
    client(
        "issuer-pss-ambiguous", classic, "-trace", "-request-tais", standalone_tai,
        "-sigalgs", base_sigalgs, offered_sigalgs={0x0804: True},
    )  # fmt: skip


def check_pq_select(path, ca, nginx_args, proc):
    """PQC-13a: the standalone leaf only goes to a TLS 1.3 client that offers
    ML-DSA-65 and names the issuing CA; everyone else keeps EC/RSA."""
    snapshot = pq_snapshot(path)
    wait_for(
        lambda: PQ_VALIDATED in (path / "error.log").read_text(),
        proc,
        ca,
        path / "error.log",
        "standalone snapshot was not published",
    )
    stop_nginx_checked(proc, ca)
    valid = snapshot.read_bytes()
    chain = (path / "store" / NAME / "fullchain.pem").read_bytes()
    # The mock CA's PQ leaf has an empty issuer, which no client can name.
    issuer_pem, leaf_pem, leaf_key = pq_select_chain(path, "PQS Select Root", "sel")
    other_ca_pem, _, _ = pq_select_chain(path, "PQS Unrelated Root", "unr")
    leaf_text, _ = openssl("x509", "-noout", "-issuer", data=leaf_pem.read_bytes())
    assert b"PQS Select Root" in leaf_text, leaf_text
    snapshot_data = pq_snapshot_rebuild(
        valid, chain=leaf_pem.read_bytes(), key=leaf_key.read_bytes()
    )
    staged = snapshot.with_name("fixture.tmp")
    staged.write_bytes(snapshot_data)
    staged.chmod(0o600)
    staged.replace(snapshot)
    pq_spki = spki_sha256(key_pem=leaf_key.read_bytes())
    assert pq_spki == spki_sha256(cert_pem=leaf_pem.read_bytes())
    # A second configured name with its own classical certificate and no
    # standalone snapshot, on the same listener and under the default policy.
    other_dir = path / "store" / OTHER
    other_dir.mkdir(mode=0o700)
    openssl(
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-keyout", other_dir / "privkey.pem",
        "-out", other_dir / "fullchain.pem", "-subj", f"/CN={OTHER}",
        "-addext", f"subjectAltName=DNS:{OTHER}", "-days", 30,
    )  # fmt: skip
    other_chain = (other_dir / "fullchain.pem").read_bytes()
    config = re.sub(
        r"autocert_pqc_profile [^;]*;", "", (path / "nginx.conf").read_text()
    )
    assert "autocert_pqc" not in config and config.count("autocert on;") == 1
    names = f"server_name {NAME};"
    assert config.count(names) == 1
    config = config.replace(names, f"server_name {NAME} {OTHER};")
    log, sock, conf = path / "select.log", path / "select.sock", path / "select.conf"
    off_sock = path / "select-off.sock"
    if os.environ.get("PQC_TEST_TAI") == "1":
        fallback = path / "store" / NAME
        # Keep the no-SNI certificate on the native default. Both names still
        # use the same managed context for SNI and PQ selection.
        native_default = (
            f"    server {{ listen unix:{sock} ssl default_server;"
            '        server_name ""; autocert off;'
            f"        ssl_certificate {fallback}/fullchain.pem;"
            f"        ssl_certificate_key {fallback}/privkey.pem; }}\n"
        )
        off = (
            f"    server {{ listen unix:{off_sock} ssl;"
            f"        server_name {NAME}; autocert on; autocert_pqc off; }}\n"
        )
        config = config.rstrip().removesuffix("}") + native_default + off + "}\n"
    conf.write_text(
        config.replace(str(path / "nginx.pid"), str(path / "select.pid"))
        .replace(str(path / "nginx.sock"), str(sock))
        .replace(str(path / "error.log"), str(log)),
        encoding="ascii",
    )
    child = subprocess.Popen(
        [*nginx_args[:3], "-c", str(conf), "-e", str(log)], stdout=subprocess.DEVNULL
    )
    try:
        wait_for(lambda: unix_listening(sock), child, ca, log, "listener not ready")
        classic = pem_der(chain)
        pq_sigalgs = f"mldsa65:{PQ_SELECT_SIGALGS}"
        # Cold load on the first handshake, then a refresh-free second one.
        der, _ = pq_select_client(sock, NAME, pq_sigalgs)
        assert der == classic, "warm-up without a trust signal got the PQ leaf"
        loaded = f'loaded PQ standalone snapshot for "{NAME}"'
        assert loaded in log.read_text(), "snapshot not loaded"
        time.sleep(1.1)

        der, text = pq_select_client(
            sock, NAME, pq_sigalgs, ca_file=issuer_pem, anchor=issuer_pem
        )
        assert der == pem_der(leaf_pem.read_bytes()), "PQ leaf not selected"
        assert spki_sha256(cert_pem=der_pem(der)) == pq_spki, "PQ leaf not selected"
        assert re.search(r"Peer signature type: mldsa65", text), text[-1500:]
        print("PASS pq-select selected: ML-DSA-65 client naming the issuer")

        der, text = pq_select_client(sock, NAME, pq_sigalgs)
        assert der == classic, "no trust signal got the PQ leaf"
        assert "Peer signature type:" in text, text[-1500:]
        assert "mldsa65" not in text.split("Peer signature type:")[-1][:40]
        print("PASS pq-select no-signal: EC/RSA without certificate_authorities")

        der, _ = pq_select_client(sock, NAME, pq_sigalgs, ca_file=other_ca_pem)
        assert der == classic, "unrelated CA got the PQ leaf"
        print("PASS pq-select unrelated-ca: EC/RSA")

        der, _ = pq_select_client(
            sock, NAME, PQ_SELECT_SIGALGS, ca_file=issuer_pem, anchor=ca.cert
        )
        assert der == classic, "classic-only client got the PQ leaf"
        print("PASS pq-select classic-only: EC/RSA")

        der, _ = pq_select_client(
            sock, NAME, pq_sigalgs, version="-tls1_2", ca_file=issuer_pem
        )
        assert der == classic, "TLS 1.2 client got the PQ leaf"
        print("PASS pq-select tls12: EC/RSA")

        # The loader binds the snapshot to its store segment, so a real SNI
        # mismatch on one entry is unreachable: this is the second-name check.
        der, _ = pq_select_client(
            sock,
            OTHER,
            pq_sigalgs,
            ca_file=issuer_pem,
            anchor=other_dir / "fullchain.pem",
        )
        assert der == pem_der(other_chain), "second name did not get its own cert"
        assert spki_sha256(cert_pem=der_pem(der)) != pq_spki
        print("PASS pq-select cross-sni: second name never gets the PQ leaf")

        # Root -> intermediate -> leaf. The client names and trusts only the
        # root, so selection must match it through the held intermediate, and
        # the handshake verifies only if that intermediate is sent.
        root, deep_leaf, deep_key = pq_select_chain(
            path, "PQS Deep Root", "deep", via="PQS Deep Intermediate"
        )
        intermediate = path / "deep-int.pem"
        pq_tai_publish(
            valid, snapshot, deep_leaf.read_bytes() + intermediate.read_bytes(),
            deep_key.read_bytes(),
        )  # fmt: skip
        time.sleep(1.1)
        der, text = pq_select_client(sock, NAME, pq_sigalgs, ca_file=root, anchor=root)
        sent = pq_sent_chain(text)
        expected = [pem_der(c.read_bytes()) for c in (deep_leaf, intermediate)]
        assert sent == expected, f"sent {len(sent)} certificates: {text[-1500:]}"
        assert "Verify return code: 0 (ok)" in text, text[-1500:]
        assert re.search(r"Peer signature type: mldsa65", text), text[-1500:]
        print("PASS pq-select three-level: leaf and intermediate, verified to root")

        # An RSA root signs the intermediate with PKCS#1 SHA-512. s_client sends no
        # signature_algorithms_cert, so signature_algorithms also limits the
        # chain's certificate signatures (RFC 8446 4.2.3). Both clients can
        # verify mldsa65 and name the root; only rsa_pkcs1_sha512 differs.
        # (OpenSSL lets an offered RSA-PSS scheme cover PKCS#1 of its digest, so
        # the digest must be one the base list lacks.)
        root, rsa_leaf, rsa_key = pq_select_chain(
            path, "PQS RSA Chain Root", "rsaroot", issuer_key=("rsa:2048",),
            via="PQS RSA Chain Intermediate", via_signopts=("-sha512",),
        )  # fmt: skip
        intermediate = path / "rsaroot-int.pem"
        signed, _ = openssl("x509", "-noout", "-text", "-in", intermediate)
        assert b"Signature Algorithm: sha512WithRSAEncryption" in signed, signed
        pq_tai_publish(
            valid, snapshot, rsa_leaf.read_bytes() + intermediate.read_bytes(),
            rsa_key.read_bytes(),
        )  # fmt: skip
        time.sleep(1.1)
        der, text = pq_select_client(
            sock, NAME, f"{pq_sigalgs}:rsa_pkcs1_sha512", ca_file=root, anchor=root
        )
        expected = [pem_der(c.read_bytes()) for c in (rsa_leaf, intermediate)]
        assert pq_sent_chain(text) == expected, text[-1500:]
        assert re.search(r"Peer signature type: mldsa65", text), text[-1500:]
        print("PASS pq-select chain-sigalg offered: PQ chain, verified to root")
        rejected = "PQ chain not acceptable to the peer"
        before = log.read_text().count(rejected)
        der, _ = pq_select_client(sock, NAME, pq_sigalgs, ca_file=root)
        assert der == classic, "unoffered chain signature got the PQ leaf"
        assert log.read_text().count(rejected) == before + 1, "chain check not reached"
        print("PASS pq-select chain-sigalg unoffered: chain rejected, EC/RSA")

        # A leaf-only snapshot signed by an Ed25519 root. Only the leaf's own
        # signature needs ed25519, which SSL_check_chain() does not judge.
        root, ed_leaf, ed_key = pq_select_chain(
            path, "PQS Ed25519 Root", "edroot", issuer_key=("ED25519",)
        )
        pq_tai_publish(valid, snapshot, ed_leaf.read_bytes(), ed_key.read_bytes())
        time.sleep(1.1)
        der, text = pq_select_client(
            sock, NAME, f"{pq_sigalgs}:ed25519", ca_file=root, anchor=root
        )
        assert der == pem_der(ed_leaf.read_bytes()), "offered leaf signature refused"
        assert re.search(r"Peer signature type: mldsa65", text), text[-1500:]
        print("PASS pq-select leaf-sigalg offered: PQ leaf, verified to root")
        der, _ = pq_select_client(sock, NAME, pq_sigalgs, ca_file=root)
        assert der == classic, "unoffered leaf signature got the PQ leaf"
        print("PASS pq-select leaf-sigalg unoffered: EC/RSA")

        for label, usage in (
            ("signing", "critical,digitalSignature"),
            ("no-signing", "critical,keyAgreement"),
        ):
            root, ku_leaf, ku_key = pq_select_chain(
                path, f"PQS Usage {label}", f"ku-{label}", key_usage=usage
            )
            pq_tai_publish(valid, snapshot, ku_leaf.read_bytes(), ku_key.read_bytes())
            time.sleep(1.1)
            der, _ = pq_select_client(sock, NAME, pq_sigalgs, ca_file=root)
            want = pem_der(ku_leaf.read_bytes()) if label == "signing" else classic
            assert der == want, f"Key Usage {usage}: wrong certificate"
            print(f"PASS pq-select key-usage {label}")
        staged = snapshot.with_name("fixture.tmp")
        staged.write_bytes(snapshot_data)
        staged.chmod(0o600)
        staged.replace(snapshot)
        time.sleep(1.1)
        if os.environ.get("PQC_TEST_TAI") == "1":
            check_pq_tai(
                path, sock, off_sock, log, ca, child, valid,
                (issuer_pem, leaf_pem, leaf_key), classic, pem_der(other_chain),
            )  # fmt: skip
        assert not ca.failures, ca.failures
    finally:
        stop_nginx(child)
    drain_ca(ca)
    assert_teardown_failures(ca)
    assert ca.created == ca.finalized == ca.downloads == [CLASSIC, PQ]
    assert not ca.failures, ca.failures
    print("PASS pq-select: standalone leaf only for ML-DSA-65 + issuer match")


ACME_REFUSED = "ACME account registration failed for https://127.0.0.1:9/directory"


def unrelated_trust(path):
    """A trust file that loads and signs no CA: ACME never gets a connection."""
    cert = path / "unrelated-acme-trust.pem"
    openssl(
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-keyout", path / "unrelated-acme-trust.key", "-out", cert,
        "-days", 2, "-subj", "/CN=Unrelated ACME CA",
    )  # fmt: skip
    return cert


def pq_strict_client(
    port,
    name,
    trust,
    *,
    groups,
    advertise=None,
    address="127.0.0.1",
    send_sni=True,
    verify_ip=None,
    client=None,
    trust_anchors=None,
    landmark_trust=(),
    session_in=None,
    session_out=None,
):
    cmd = [
        os.environ.get("PQC_OPENSSL", "openssl"), "s_client",
        "-connect", f"{address}:{port}", "-tls1_3", "-groups", groups,
        "-showcerts", "-state", "-ign_eof", "-verify_return_error",
        "-no-CApath", "-no-CAstore",
    ]  # fmt: skip
    cmd += ["-servername", name] if send_sni else ["-noservername"]
    cmd += (
        ["-verify_hostname", name] if verify_ip is None else ["-verify_ip", verify_ip]
    )
    if advertise is not None:
        cmd += ["-requestCAfile", str(advertise)]
    if client is not None:
        cert, key = client
        cmd += ["-cert", str(cert), "-key", str(key)]
    if trust_anchors is not None:
        cmd += ["-request-tais", trust_anchors]
    if landmark_trust:
        # The pinned CLI loads MTC trust into the default verification store.
        cmd += ["-CAfile", str(trust), *landmark_trust]
    else:
        cmd += ["-no-CAfile", "-verifyCAfile", str(trust)]
    if session_in is not None:
        cmd += ["-sess_in", str(session_in)]
    if session_out is not None:
        cmd += ["-sess_out", str(session_out)]
    return subprocess.run(
        cmd,
        input=f"GET / HTTP/1.0\r\nHost: {name}\r\n\r\n".encode("ascii"),
        capture_output=True,
        timeout=10,
        check=False,
    )


def pq_lifecycle_body_matches(wire, status, body):
    marker = f"HTTP/1.1 {status} ".encode()
    start = wire.find(marker)
    if start < 0:
        return False
    _, separator, actual_body = wire[start:].partition(b"\r\n\r\n")
    # s_client appends its own close notification after the server response.
    return bool(separator) and actual_body == body + b"closed\n"


def pq_lifecycle_worker_exited(log, start, worker):
    return (
        re.search(
            rf"worker process {worker} exited with code 0[ \t]*\r?\n",
            log[start:],
            re.MULTILINE,
        )
        is not None
    )


def pq_strict_verify(
    result,
    label,
    expected_leaf,
    group_line,
    auth,
    body,
    *,
    status=200,
    exact_body=False,
):
    wire = result.stdout
    assert result.returncode == 0, (label, result.stderr.decode(), wire[-1600:])
    assert b"Verify return code: 0 (ok)" in wire, (label, wire[-1600:])
    observed = sha256(pem_der(wire))
    expected = sha256(pem_der(expected_leaf.read_bytes()))
    assert observed == expected, (
        f"{label}: unexpected leaf SHA-256 {observed}, expected {expected}"
    )
    assert b"New, TLSv1.3" in wire, (label, wire[-1600:])
    assert group_line in wire.splitlines(), (label, wire[-1600:])
    assert f"Peer signature type: {auth}\n".encode() in wire, (label, wire[-1600:])
    assert f"HTTP/1.1 {status} ".encode() in wire and body in wire, (
        label,
        wire[-1600:],
    )
    if exact_body:
        assert pq_lifecycle_body_matches(wire, status, body), (label, wire[-1600:])
    print(
        f"PASS {label}: verified {auth} leaf SHA-256={observed}, "
        f"{group_line.decode()}, HTTP {status}"
    )


def pq_strict_reject(result, label, error):
    assert result.returncode != 0, f"{label}: TLS unexpectedly succeeded"
    assert error in result.stderr, (label, result.stderr.decode())
    assert b"HTTP/1." not in result.stdout, (label, result.stdout[-1600:])
    print(f"PASS {label}: {error.decode()}, no HTTP response")


def check_pq_strict(path, ca, nginx_args, proc):
    """PQC-14a: full managed TLS over TCP with an independently verified root."""
    snapshot = pq_snapshot(path)
    wait_for(
        lambda: PQ_VALIDATED in (path / "error.log").read_text(),
        proc, ca, path / "error.log", "standalone snapshot was not published",
    )  # fmt: skip
    stop_nginx_checked(proc, ca)
    root, leaf, key = pq_select_chain(path, "PQS Strict Root", "strict")
    snapshot.write_bytes(
        pq_snapshot_rebuild(
            snapshot.read_bytes(),
            first="autocert-pq 3",
            chain=leaf.read_bytes(),
            key=key.read_bytes(),
            challenge="tls-alpn-01",
            authorization="fresh",
            validator="pq-tls-alpn-01",
        )
    )

    for name in (OTHER, THIRD):
        store = path / "store" / name
        store.mkdir(mode=0o700)
        openssl(
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-keyout", store / "privkey.pem", "-out", store / "fullchain.pem",
            "-subj", f"/CN={name}", "-addext", f"subjectAltName=DNS:{name}", "-days", 1,
        )  # fmt: skip

    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]

    conf, log = path / "strict.conf", path / "strict.log"
    conf.write_text(
        f"""
daemon off;
master_process off;
pid {path}/strict.pid;
error_log {log} debug;
events {{ worker_connections 64; }}
http {{
    ssl_protocols TLSv1.3;
    ssl_session_cache off;
    ssl_session_tickets off;
    autocert_store_path {path}/store;
    autocert_ca {ca.base}/directory;
    autocert_ca_trusted_certificate {unrelated_trust(path)};
    server {{ listen 127.0.0.1:{port} ssl default_server;
        server_name {THIRD};
        autocert on;
        return 200 "ordinary sibling";
    }}
    server {{ listen 127.0.0.1:{port} ssl;
        server_name {NAME} {OTHER};
        autocert on;
        autocert_pqc require;
        return 200 "strict standalone";
    }}
}}
""",
        encoding="ascii",
    )

    def listening():
        with socket.socket() as probe:
            return probe.connect_ex(("127.0.0.1", port)) == 0

    hybrid = "X25519MLKEM768"
    fatal = b"alert read:fatal:internal error"
    child = subprocess.Popen(
        [*nginx_args[:3], "-c", str(conf), "-e", str(log)], stdout=subprocess.DEVNULL
    )
    try:
        wait_for(listening, child, ca, log, "TCP listener not ready")
        result = pq_strict_client(port, NAME, root, groups=hybrid, advertise=root)
        pq_strict_verify(
            result,
            "pq-select-strict standalone",
            leaf,
            b"Negotiated TLS1.3 group: X25519MLKEM768",
            "mldsa65",
            b"strict standalone",
        )

        result = pq_strict_client(port, NAME, ca.cert, groups=hybrid, advertise=root)
        pq_strict_reject(
            result,
            "pq-select-strict advertised-root-untrusted",
            b"certificate verify failed",
        )

        # A classical fallback would validate with these trust files.
        result = pq_strict_client(port, NAME, ca.cert, groups=hybrid)
        pq_strict_reject(
            result, "pq-select-strict standalone-ineligible-without-ca-name", fatal
        )

        missing_classic = path / "store" / OTHER / "fullchain.pem"
        result = pq_strict_client(
            port, OTHER, missing_classic, groups=hybrid, advertise=root
        )
        pq_strict_reject(result, "pq-select-strict standalone-absent", fatal)

        sibling = path / "store" / THIRD / "fullchain.pem"
        result = pq_strict_client(port, THIRD, sibling, groups="P-256")
        pq_strict_verify(
            result,
            "pq-select-strict classical-sibling",
            sibling,
            b"Peer Temp Key: ECDH, prime256v1, 256 bits",
            "ecdsa_secp256r1_sha256",
            b"ordinary sibling",
        )
        assert not ca.failures, ca.failures
    finally:
        stop_nginx(child)
    drain_ca(ca)
    assert_teardown_failures(ca)
    assert ca.created == ca.finalized == ca.downloads == [CLASSIC, PQ]
    assert not ca.failures, ca.failures


def plant_pq_standalone_snapshot(path, name, root, leaf, key):
    """Plant a strict serving fixture with the real leaf dates and anchor."""
    snapshot = path / "store" / ".pqc" / name / "standalone"
    snapshot.parent.parent.mkdir(mode=0o700, exist_ok=True)
    snapshot.parent.mkdir(mode=0o700)
    chain, private_key = leaf.read_bytes(), key.read_bytes()
    dates, _ = openssl("x509", "-noout", "-dates", "-dateopt", "iso_8601", data=chain)
    before, after = (
        line.split("=", 1)[1].replace(" ", "T") for line in dates.decode().splitlines()
    )
    anchor = sha256(pem_der(root.read_bytes()))
    header = (
        "autocert-pq 3\n"
        f"generation={os.urandom(16).hex()}\n"
        "variant=standalone\nalgorithm=ML-DSA-65\n"
        f"identifier={name}\nprofile={PQ}\nchallenge=tls-alpn-01\n"
        "authorization=fresh\n"
        f"directory_sha256={sha256(b'local directory')}\n"
        f"order_sha256={sha256(b'local order')}\n"
        f"certificate_url_sha256={sha256(b'local certificate')}\n"
        f"not_before={before}\nnot_after={after}\ntrust=x509\nproof=absent\n"
        f"anchor_sha256={anchor}\nlandmarks_sha256=-\nsubtrees_sha256=-\n"
        f"chain_bytes={len(chain)}\nkey_bytes={len(private_key)}\n"
        f"chain_not_after={pq_chain_expiry(chain)}\nvalidator=pq-tls-alpn-01\n\n"
    )
    snapshot.write_bytes(header.encode("ascii") + chain + private_key)
    snapshot.chmod(0o600)


def check_pq_strict_landmark(nginx, path):
    """Verify strict managed authentication with the pinned shared backend."""
    path.mkdir(mode=0o700)
    (path / "logs").mkdir()
    (path / "store").mkdir(mode=0o700)
    root, standalone, key = pq_select_chain(path, "Strict Standalone Root", "strict")
    plant_pq_standalone_snapshot(path, NAME, root, standalone, key)
    snapshot = pq_snapshot(path)
    fixture = PQLandmarkFixture(path, snapshot.read_bytes())
    landmark_tai = f"{MTC_CA_ID}.1.{MTC_LOG}.3"
    standalone_tai = "32473.2"
    landmark, subtrees = fixture.publish(1, landmark_tai)
    annotated = pq_tai_chain(path, standalone.read_bytes(), standalone_tai)
    pq_tai_publish(fixture.snapshot, snapshot, annotated, key.read_bytes())

    classical = {}
    for name in (NAME, OTHER):
        store = path / "store" / name
        store.mkdir(mode=0o700)
        classical[name] = store / "fullchain.pem"
        openssl(
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-keyout", store / "privkey.pem", "-out", classical[name],
            "-subj", f"/CN={name}", "-addext", f"subjectAltName=DNS:{name}", "-days", 1,
        )  # fmt: skip

    trust = path / "trusted.pem"
    trust.write_bytes(root.read_bytes() + classical[NAME].read_bytes())
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]

    conf, log = path / "strict.conf", path / "strict.log"
    conf.write_text(
        f"""
daemon off;
master_process off;
pid {path}/strict.pid;
error_log {log} debug;
events {{ worker_connections 64; }}
http {{
    ssl_protocols TLSv1.3;
    ssl_session_cache off;
    ssl_session_tickets off;
    autocert_store_path {path}/store;
    autocert_ca https://127.0.0.1:1/directory;
    autocert_ca_trusted_certificate {unrelated_trust(path)};
    server {{ listen 127.0.0.1:{port} ssl default_server;
        server_name {OTHER};
        autocert on;
        autocert_pqc auto;
        return 200 "ordinary sibling";
    }}
    server {{ listen 127.0.0.1:{port} ssl;
        server_name {NAME};
        autocert on;
        autocert_pqc require;
        return 200 "strict landmark fixture";
    }}
}}
""",
        encoding="ascii",
    )

    def listening():
        with socket.socket() as probe:
            return probe.connect_ex(("127.0.0.1", port)) == 0

    def connect(tai, advertise=None):
        # Loading local MTC trust also adds its IDs to the ClientHello.
        mtc_trust = fixture.trust(subtrees) if tai == landmark_tai else ()
        return pq_strict_client(
            port, NAME, trust, groups="X25519MLKEM768", advertise=advertise,
            trust_anchors=tai, landmark_trust=mtc_trust,
        )  # fmt: skip

    child = subprocess.Popen(
        [nginx, "-p", str(path), "-c", str(conf), "-e", str(log)],
        stdout=subprocess.DEVNULL,
    )
    try:
        wait_for(listening, child, None, log, "TCP listener not ready")
        for label, tai, advertised, leaf in (
            ("matching-preferred", landmark_tai, root, landmark),
            ("matching-only", landmark_tai, None, landmark),
            ("standalone-tai", standalone_tai, None, standalone),
            ("mismatched-standalone", "32473.3", root, standalone),
            ("absent-standalone", None, root, standalone),
        ):
            pq_strict_verify(
                connect(tai, advertised), f"pq-strict-landmark {label}", leaf,
                b"Negotiated TLS1.3 group: X25519MLKEM768", "mldsa65",
                b"strict landmark fixture", exact_body=True,
            )  # fmt: skip

        # The client still trusts the classical leaf, so classical fallback
        # would succeed even without an eligible PQ credential.
        for label, tai in (("mismatched", "32473.3"), ("absent", None)):
            result = connect(tai)
            pq_strict_reject(
                result, f"pq-strict-landmark {label}-no-eligible-standalone",
                b"alert read:fatal:handshake failure",
            )  # fmt: skip
            assert b"-----BEGIN CERTIFICATE-----" not in result.stdout, label

        sibling = pq_strict_client(
            port, OTHER, classical[OTHER], groups="P-256",
            trust_anchors=landmark_tai, landmark_trust=fixture.trust(subtrees),
        )  # fmt: skip
        pq_strict_verify(
            sibling, "pq-strict-landmark classical-sibling", classical[OTHER],
            b"Peer Temp Key: ECDH, prime256v1, 256 bits", "ecdsa_secp256r1_sha256",
            b"ordinary sibling", exact_body=True,
        )  # fmt: skip
    finally:
        stop_nginx(child)


def plant_classical_certificate(path, names, certificate, key):
    for name in names:
        store = path / "store" / name
        store.mkdir(mode=0o700)
        (store / "fullchain.pem").write_bytes(certificate.read_bytes())
        private_key = store / "privkey.pem"
        private_key.write_bytes(key.read_bytes())
        private_key.chmod(0o600)


def check_pq_strict_separate_listeners(nginx, path):
    """Verify isolated strict and auto TCP listener contracts offline."""
    path.mkdir(mode=0o700)
    (path / "logs").mkdir()
    (path / "store").mkdir(mode=0o700)
    strict_name, classical_name = NAME, THIRD
    strict_root, strict_leaf, strict_key = pq_select_chain(
        path, "Separate Listener Root", "strict"
    )
    plant_pq_standalone_snapshot(
        path, strict_name, strict_root, strict_leaf, strict_key
    )
    ordinary, ordinary_key = path / "ordinary.pem", path / "ordinary.key"
    openssl(
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-days",
        1,
        "-keyout",
        ordinary_key,
        "-out",
        ordinary,
        "-subj",
        f"/CN={classical_name}",
        "-addext",
        f"subjectAltName=DNS:{classical_name}",
    )
    plant_classical_certificate(path, (classical_name,), ordinary, ordinary_key)

    loopback = "127.0.0.1"
    conf, log = path / "listeners.conf", path / "listeners.log"
    command = [str(nginx), "-p", str(path), "-c", str(conf), "-e", str(log)]

    def configuration_for(strict_port, classical_port, pid):
        return f"""
    daemon off;
    master_process off;
    pid {pid};
    error_log {log} debug;
    events {{ worker_connections 64; }}
    http {{
        ssl_protocols TLSv1.3;
        ssl_session_cache off;
        ssl_session_tickets off;
        ssl_certificate {ordinary};
        ssl_certificate_key {ordinary_key};
        autocert_store_path {path}/store;
        autocert_ca https://127.0.0.1:9/directory;
        autocert_ca_trusted_certificate {unrelated_trust(path)};
        server {{
            listen {loopback}:{strict_port} ssl default_server;
            server_name {strict_name};
            autocert on;
            autocert_pqc require;
            return 200 "standalone TCP";
        }}
        server {{
            listen {loopback}:{classical_port} ssl default_server;
            server_name {classical_name};
            autocert on;
            autocert_pqc auto;
            return 200 "classical TCP";
        }}
    }}
    """

    def check_configuration(text, required_error=None):
        conf.write_text(text, encoding="ascii")
        result = subprocess.run(
            [*command, "-t"], capture_output=True, timeout=10, check=False
        )
        if required_error is None:
            assert result.returncode == 0, result.stderr.decode()
        else:
            assert result.returncode != 0, "unsupported strict configuration passed"
            assert required_error in result.stderr, result.stderr.decode()

    child = None
    for attempt in range(3):
        pid = path / f"nginx-{attempt}.pid"
        with socket.socket() as primary, socket.socket() as secondary:
            primary.bind((loopback, 0))
            secondary.bind((loopback, 0))
            strict_port, classical_port = (
                primary.getsockname()[1],
                secondary.getsockname()[1],
            )
            configuration = configuration_for(strict_port, classical_port, pid)
            check_configuration(configuration)
            unsupported = configuration.replace(
                "autocert_pqc require;", "autocert_pqc require; ssl_protocols TLSv1.2;"
            )
            check_configuration(unsupported, b"tls13-disabled")
            check_configuration(
                unsupported.replace("autocert_pqc require;", "autocert_pqc auto;")
            )
            check_configuration(configuration)
        log.write_text("", encoding="ascii")
        child = subprocess.Popen(command, stdout=subprocess.DEVNULL)
        deadline = time.monotonic() + 14
        while time.monotonic() < deadline:
            if child.poll() is not None:
                break
            if pid.exists() and pid.read_text().strip() == str(child.pid):
                break
            time.sleep(0.05)
        else:
            stop_nginx(child)
            raise AssertionError("dedicated TCP listeners did not start")
        if child.poll() is None:
            break
        errors = [line for line in log.read_text().splitlines() if "[emerg]" in line]
        if (
            errors
            and all(
                "(98: Address already in use)" in line
                or "still could not bind()" in line
                for line in errors
            )
            and any("(98: Address already in use)" in line for line in errors)
            and attempt < 2
        ):
            continue
        raise AssertionError(f"dedicated TCP listeners failed: {errors}")

    print("PASS strict TLS 1.2-only refusal and auto acceptance")

    def check_body(result, label, expected):
        marker = b"HTTP/1.1 200 "
        response = result.stdout[result.stdout.index(marker) :]
        _, separator, body = response.partition(b"\r\n\r\n")
        assert separator and body == expected + b"closed\n", (label, body)

    client = pq_strict_client
    verify = pq_strict_verify
    try:
        result = client(
            strict_port,
            strict_name,
            strict_root,
            groups="X25519MLKEM768",
            advertise=strict_root,
        )
        check_body(result, "standalone TCP", b"standalone TCP")
        verify(
            result,
            "standalone TCP",
            strict_leaf,
            b"Negotiated TLS1.3 group: X25519MLKEM768",
            "mldsa65",
            b"standalone TCP",
        )

        result = client(strict_port, strict_name, strict_root, groups="X25519MLKEM768")
        pq_strict_reject(
            result,
            "standalone TCP with missing issuer signal",
            b"alert read:fatal:internal error",
        )

        result = client(classical_port, classical_name, ordinary, groups="P-256")
        check_body(result, "classical TCP after strict refusal", b"classical TCP")
        verify(
            result,
            "classical TCP after strict refusal",
            ordinary,
            b"Peer Temp Key: ECDH, prime256v1, 256 bits",
            "ecdsa_secp256r1_sha256",
            b"classical TCP",
        )
    finally:
        stop_nginx(child)

    print("PASS pq-strict-separate-listeners: verified strict and auto TCP identities")


def check_pq_strict_routing(nginx, path):
    """PQC-14c: distinguish TLS listener policy, SNI and the verified identity."""
    path.mkdir()
    (path / "logs").mkdir()
    (path / "store").mkdir(mode=0o700)
    ip, wrong_ip, undeclared_ip = "127.0.0.1", "127.0.0.2", "127.0.0.3"
    auto_ip = "127.0.0.4"
    dns_credential = pq_select_chain(path, "Routing DNS Root", "routing-dns")
    ip_credential = pq_select_chain(
        path, "Routing IP Root", "routing-ip", san=f"IP:{ip}"
    )
    plant_pq_standalone_snapshot(path, NAME, *dns_credential)
    plant_pq_standalone_snapshot(path, ip, *ip_credential)
    # The identifier and key are consistent, but the DNS-only leaf has no IP SAN.
    plant_pq_standalone_snapshot(path, wrong_ip, *dns_credential)
    dns_root, dns_leaf, _ = dns_credential
    ip_root, ip_leaf, _ = ip_credential

    ordinary, ordinary_key = path / "ordinary.pem", path / "ordinary.key"
    openssl(
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-keyout", ordinary_key, "-out", ordinary, "-days", 1,
        "-subj", f"/CN={THIRD}",
        "-addext",
        f"subjectAltName=DNS:{THIRD},IP:{ip},IP:{wrong_ip},IP:{undeclared_ip},IP:{auto_ip}",
    )  # fmt: skip
    plant_classical_certificate(path, (THIRD, auto_ip), ordinary, ordinary_key)

    with socket.socket() as primary, socket.socket() as secondary:
        primary.bind((ip, 0))
        secondary.bind((ip, 0))
        strict_port, auto_port = primary.getsockname()[1], secondary.getsockname()[1]

    conf, log = path / "routing.conf", path / "routing.log"
    worker_user = "user root;" if os.geteuid() == 0 else ""
    configuration = f"""
daemon off;
{worker_user}
pid {path}/routing.pid;
error_log {log} debug;
events {{ worker_connections 64; }}
http {{
    ssl_protocols TLSv1.3;
    ssl_session_cache shared:PqcRouting:1m;
    ssl_session_tickets on;
    ssl_early_data on;
    ssl_certificate {ordinary};
    ssl_certificate_key {ordinary_key};
    autocert_store_path {path}/store;
    autocert_ca https://127.0.0.1:9/directory;
    autocert_ca_trusted_certificate {unrelated_trust(path)};
    server {{
        listen {ip}:{strict_port} ssl default_server;
        listen {wrong_ip}:{strict_port} ssl default_server;
        listen {undeclared_ip}:{strict_port} ssl default_server;
        listen {ip}:{auto_port} ssl;
        server_name {NAME} {ip} {wrong_ip};
        autocert on;
        autocert_pqc require;
        return 200 "strict listener";
    }}
    server {{
        listen {ip}:{strict_port} ssl;
        listen {ip}:{auto_port} ssl default_server;
        listen {auto_ip}:{auto_port} ssl default_server;
        server_name {THIRD} {auto_ip};
        autocert on;
        autocert_pqc auto;
        return 200 "ordinary sibling";
    }}
}}
"""
    conf.write_text(configuration, encoding="ascii")

    def listening():
        with socket.socket() as probe:
            return probe.connect_ex((ip, strict_port)) == 0

    hybrid = "X25519MLKEM768"
    hybrid_line = f"Negotiated TLS1.3 group: {hybrid}".encode()
    classical_line = b"Peer Temp Key: ECDH, prime256v1, 256 bits"
    fatal = b"alert read:fatal:internal error"
    ip_route = {"send_sni": False, "verify_ip": ip}
    label = "pq-strict-routing"

    def check_sessions(phase, *, early_data):
        for port, name, trust, leaf, route in (
            (strict_port, ip, ip_root, ip_leaf, ip_route),
            (auto_port, NAME, dns_root, dns_leaf, {}),
        ):
            ticket = path / f"strict-{phase}-{port}.pem"
            result = pq_strict_client(
                port, name, trust, groups=hybrid, advertise=trust,
                session_out=ticket, **route,
            )  # fmt: skip
            probe = f"{label} {phase} strict port {port}"
            pq_strict_verify(
                result, probe, leaf, hybrid_line, "mldsa65", b"strict listener"
            )
            assert not ticket.exists(), (
                f"{probe}: strict handshake issued a session ticket"
            )
            assert b"Post-Handshake New Session Ticket" not in result.stdout, probe
            print(f"PASS {probe}: no session ticket")

        for port in (strict_port, auto_port):
            ticket = path / f"ordinary-{phase}-{port}.pem"
            result = pq_strict_client(
                port, THIRD, ordinary, groups="P-256", session_out=ticket
            )
            probe = f"{label} {phase} auto port {port}"
            pq_strict_verify(
                result, probe, ordinary, classical_line, "ecdsa_secp256r1_sha256",
                b"ordinary sibling",
            )  # fmt: skip
            assert ticket.is_file(), f"{probe}: no ordinary session ticket"
            limits = re.findall(rb"Max Early Data: (\d+)", result.stdout)
            assert limits and all((int(limit) > 0) == early_data for limit in limits), (
                f"{probe}: unexpected early-data limits {limits}"
            )
            resumed = pq_strict_client(
                port, THIRD, ordinary, groups="P-256", session_in=ticket
            )
            assert resumed.returncode == 0, (probe, resumed.stderr.decode())
            assert b"Reused, TLSv1.3" in resumed.stdout, (
                f"{probe}: session did not resume"
            )
            assert b"Verify return code: 0 (ok)" in resumed.stdout, probe
            assert b"HTTP/1.1 200 " in resumed.stdout, probe
            assert b"\r\n\r\nordinary sibling" in resumed.stdout, probe
            print(f"PASS {probe}: same-vhost session resumed")

    child = subprocess.Popen(
        [nginx, "-p", str(path), "-c", str(conf), "-e", str(log)],
        stdout=subprocess.DEVNULL,
    )
    try:
        wait_for(listening, child, None, log, "TCP listener not ready")
        check_sessions("shared-cache", early_data=True)
        result = pq_strict_client(
            strict_port, ip, ip_root, groups=hybrid, advertise=ip_root, **ip_route
        )
        pq_strict_verify(
            result, f"{label} strict-default-ip", ip_leaf,
            hybrid_line, "mldsa65", b"strict listener",
        )  # fmt: skip

        # A classical fallback could validate this IP under the supplied trust.
        result = pq_strict_client(strict_port, ip, ordinary, groups=hybrid, **ip_route)
        pq_strict_reject(result, f"{label} strict-default-without-ca-name", fatal)

        result = pq_strict_client(
            strict_port, wrong_ip, ordinary, address=wrong_ip, groups=hybrid,
            advertise=dns_root, send_sni=False, verify_ip=wrong_ip,
        )  # fmt: skip
        pq_strict_reject(result, f"{label} dns-leaf-in-ip-slot", fatal)
        assert (
            f'ignoring PQ standalone snapshot for "{wrong_ip}": '
            "leaf does not cover the identifier" in log.read_text()
        ), wrong_ip

        result = pq_strict_client(
            strict_port, undeclared_ip, ordinary, address=undeclared_ip, groups=hybrid,
            advertise=ip_root, send_sni=False, verify_ip=undeclared_ip,
        )  # fmt: skip
        pq_strict_reject(result, f"{label} strict-default-undeclared-ip", fatal)

        result = pq_strict_client(
            auto_port, ip, ip_root, groups=hybrid, advertise=ip_root, verify_ip=ip
        )
        pq_strict_reject(result, f"{label} ip-literal-sni", fatal)

        result = pq_strict_client(
            auto_port, NAME, dns_root, groups=hybrid, advertise=dns_root
        )
        pq_strict_verify(
            result, f"{label} strict-sni-on-auto-default", dns_leaf,
            hybrid_line, "mldsa65", b"strict listener",
        )  # fmt: skip

        result = pq_strict_client(
            auto_port, NAME, dns_root, groups=hybrid, advertise=dns_root, verify_ip=ip
        )
        pq_strict_reject(
            result, f"{label} dns-route-verified-as-ip", b"IP address mismatch"
        )
        result = pq_strict_client(
            strict_port,
            THIRD,
            ip_root,
            groups=hybrid,
            advertise=ip_root,
            send_sni=False,
        )
        pq_strict_reject(
            result, f"{label} ip-route-verified-as-dns", b"hostname mismatch"
        )

        result = pq_strict_client(strict_port, THIRD, ordinary, groups="P-256")
        pq_strict_verify(
            result, f"{label} auto-sni-on-strict-default", ordinary,
            classical_line, "ecdsa_secp256r1_sha256", b"ordinary sibling",
        )  # fmt: skip
        result = pq_strict_client(
            auto_port, auto_ip, ordinary, address=auto_ip, groups="P-256",
            send_sni=False, verify_ip=auto_ip,
        )  # fmt: skip
        pq_strict_verify(
            result, f"{label} auto-default-no-sni", ordinary,
            classical_line, "ecdsa_secp256r1_sha256", b"ordinary sibling",
        )  # fmt: skip

        old_log = log.read_text()
        worker = re.findall(r"start worker process (\d+)", old_log)[-1]
        conf.write_text(
            configuration.replace("shared:PqcRouting:1m", "none").replace(
                "ssl_early_data on;", "ssl_early_data off;"
            ),
            encoding="ascii",
        )
        child.send_signal(signal.SIGHUP)
        wait_for(
            lambda: pq_lifecycle_worker_exited(log.read_text(), len(old_log), worker),
            child, None, log, "old session-policy worker did not exit after reload",
        )  # fmt: skip
        check_sessions("after-reload", early_data=False)
    finally:
        stop_nginx(child)


def pq_fixture_peer(port, name, groups, *, alpn=None):
    """Read the peer of a fixture protocol with its own certificate checks."""
    opts = ["-alpn", alpn] if alpn else []
    wire, _ = openssl(
        "s_client", "-connect", f"127.0.0.1:{port}", "-servername", name,
        "-tls1_3", "-groups", groups, "-showcerts", "-no-CAfile", "-no-CApath",
        "-no-CAstore", *opts, data=b"",
    )  # fmt: skip
    assert b"New, TLSv1.3" in wire, wire[-1600:]
    return wire, der_pem(pem_der(wire))


def check_pq_seeded_alpn(port, keyauth):
    groups = "P-256:X25519MLKEM768"
    wire, peer = pq_fixture_peer(port, NAME, groups, alpn="acme-tls/1")
    check_alpn_answer(wire, peer, NAME, keyauth)
    print("PASS pq-strict-credentials acme-tls/1: SAN and critical acmeIdentifier")


def check_alpn_answer(wire, peer, name, keyauth):
    assert b"ALPN protocol: acme-tls/1" in wire and b"HTTP/1." not in wire
    san, _ = openssl("x509", "-noout", "-ext", "subjectAltName", data=peer)
    names = [line.strip() for line in san.splitlines()[1:]]
    assert names == [f"DNS:{name}".encode()], san
    parsed, _ = openssl("asn1parse", data=peer)
    digest = sha256(keyauth.encode()).upper().encode()
    assert re.search(
        rb"OBJECT *:1\.3\.6\.1\.5\.5\.7\.1\.31\n[^\n]*BOOLEAN *:255\n"
        rb"[^\n]*OCTET STRING *\[HEX DUMP\]:0420" + digest + rb"$",
        parsed,
        re.MULTILINE,
    ), parsed


class LiveChallengeCA(CA):
    def validate_challenge(self, challenge, name, keyauth):
        if challenge == "dns-01":
            # The local provider hook records the TXT owner and value it publishes.
            txt = b64url(hashlib.sha256(keyauth.encode()).digest())
            self.dns_record = f"_acme-challenge.{name.removeprefix('*.')}\n{txt}\n"
            assert (self.path / "dns-record").read_text() == self.dns_record
            print(f"PASS {self.scenario}: CA verified the published TXT record")
            return

        strict = self.scenario == STRICT_ORDER
        if strict:
            result = subprocess.run(
                [
                    os.environ.get("PQC_OPENSSL", "openssl"), "s_client",
                    "-connect", f"127.0.0.1:{self.validator_port}",
                    "-servername", name, "-alpn", "acme-tls/1",
                    "-tls1_3", "-groups", "P-256", "-state",
                ],
                input=b"", capture_output=True, timeout=5, check=False,
            )  # fmt: skip
            pq_strict_reject(
                result, f"{self.scenario} classical validator", b"handshake failure"
            )
            assert b"BEGIN CERTIFICATE" not in result.stdout, result.stdout

        # A hybrid-capable validator can offer classical groups too. Check the
        # negotiated group and CertificateVerify independently of the offer.
        groups = "P-256:X25519MLKEM768" if strict else "P-256"
        wire, peer = pq_fixture_peer(
            self.validator_port, name, groups, alpn="acme-tls/1"
        )
        group_line = (
            b"Negotiated TLS1.3 group: X25519MLKEM768"
            if strict
            else b"Peer Temp Key: ECDH, prime256v1, 256 bits"
        )
        auth_line = b"Peer signature type: ecdsa_secp384r1_sha384"
        assert group_line in wire.splitlines(), wire[-1600:]
        assert auth_line in wire.splitlines(), wire[-1600:]
        check_alpn_answer(wire, peer, name, keyauth)
        print(
            f"PASS {self.scenario} validator: {group_line.decode()}, "
            f"{auth_line.decode()}, exact SAN and critical acmeIdentifier"
        )


def pq_live_ca_tls(path):
    cert, server_cert, server_key = pq_select_chain(
        path, "Loopback PQ CA", "directory", san="IP:127.0.0.1"
    )
    chain = path / "directory-chain.pem"
    chain.write_bytes(server_cert.read_bytes() + cert.read_bytes())
    return cert, path / "directory-ca.key", (chain, server_key)


def live_dns_hooks(path):
    add, remove = path / "dns-add", path / "dns-remove"
    for hook, script in (
        (add, """printf '%s\\n' "$@" > "${0%/*}/dns-record"\n"""),
        (
            remove,
            """printf '%s\\n' "$@" > "${0%/*}/dns-removed"
unlink "${0%/*}/dns-record"
""",
        ),
    ):
        hook.write_text(f"#!/bin/sh\nset -eu\n{script}", encoding="ascii")
        hook.chmod(0o700)
    return f"""
    autocert_dns_hook_add {add};
    autocert_dns_hook_remove {remove};
    autocert_dns_propagation_delay 0;
"""


def check_live_challenge_order(nginx, path, cert, key, scenario):
    strict = scenario == STRICT_ORDER
    challenge = LIVE_CHALLENGES[scenario]
    profile = PQ if strict else CLASSIC
    path.mkdir()
    (path / "logs").mkdir()
    (path / "store").mkdir(mode=0o700)
    config, log = path / "nginx.conf", path / "error.log"
    log.touch()
    tls = None
    if strict:
        cert, key, tls = pq_live_ca_tls(path)
    hooks = live_dns_hooks(path) if challenge == "dns-01" else ""

    def factory(*args):
        ca = LiveChallengeCA(*args, tls=tls)
        ca.validator_port = port
        return ca

    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
        with running_ca(path, scenario, cert, key, (NAME,), factory=factory) as ca:
            directory = f"{ca.base}/directory"
            mapping = (
                f"autocert_pqc_profile {directory} {PQ} ML-DSA-65;"
                if strict
                else f"autocert_profile {CLASSIC};"
            )
            config.write_text(
                f"""
    daemon off;
    master_process off;
    pid {path}/nginx.pid;
    error_log {log} debug;
    events {{ worker_connections 64; }}
    http {{
        ssl_protocols TLSv1.3;
        autocert_ca {directory};
        autocert_ca_trusted_certificate {cert};
        autocert_ca_issuance_certificate {cert};
        autocert_store_path {path}/store;
        autocert_challenge {challenge};
        {hooks}
        {mapping}
        server {{
            listen 127.0.0.1:{port} ssl;
            server_name {NAME};
            autocert on;
            autocert_pqc {"require" if strict else "auto"};
            return 200 "{scenario}";
        }}
    }}
    """,
                encoding="ascii",
            )
            args = [nginx, "-p", str(path), "-c", str(config), "-e", str(log)]
            snapshot = (
                pq_snapshot(path) if strict else path / "store" / NAME / "fullchain.pem"
            )
            assert not snapshot.exists()
            reserve.close()
            proc = subprocess.Popen(args, stdout=subprocess.DEVNULL)
            try:
                if strict:
                    wait_for(
                        lambda: PQ_VALIDATED in log.read_text(),
                        proc,
                        ca,
                        log,
                        "fresh strict order did not validate",
                    )
                else:
                    wait_for(
                        snapshot.is_file, proc, ca, log, "fresh order did not publish"
                    )
                issued = ca.orders[0]["leaf"]
                if strict:
                    root_hash = sha256(pem_der(cert.read_bytes()))
                    digest = check_pq_snapshot(
                        ca, snapshot, 0, "x509", root_hash, strict=True
                    )
                    print(
                        f"PASS {scenario}: stored v3 fresh TLS-ALPN-01 tuple "
                        f"SHA-256={digest}"
                    )
                else:
                    assert snapshot.read_bytes() == issued
                    if challenge == "dns-01":
                        assert not (path / "dns-record").exists()
                        assert (path / "dns-removed").read_text() == ca.dns_record
            finally:
                stop_nginx(proc)
            drain_ca(ca)
            assert not ca.failures, ca.failures
            assert ca.created == ca.finalized == ca.downloads == [profile], ca.wire
            actions = [url for method, url, _ in ca.wire if method == "POST"]
            assert actions[-6:] == [
                "/authz/0",
                "/challenge/0",
                "/authz/0",
                "/finalize/0",
                "/order/0",
                "/cert/0",
            ], actions

    if strict:
        # Restart against the same store after the CA exits. This handshake
        # must select the persisted standalone leaf from the fresh order.
        expected = path / "issued.pem"
        expected.write_bytes(issued)

        def listening():
            with socket.socket() as probe:
                return probe.connect_ex(("127.0.0.1", port)) == 0

        proc = subprocess.Popen(args, stdout=subprocess.DEVNULL)
        try:
            wait_for(listening, proc, None, log, "serving process did not start")
            result = pq_strict_client(
                port, NAME, cert, groups="X25519MLKEM768", advertise=cert
            )
            pq_strict_verify(
                result, scenario, expected, b"Negotiated TLS1.3 group: X25519MLKEM768",
                "mldsa65", scenario.encode("ascii"),
            )  # fmt: skip
            assert sha256(snapshot.read_bytes()) == digest
        finally:
            stop_nginx(proc)
    else:
        print(f"PASS {scenario}: fresh CA-validated certificate issued and stored")


def check_pq_classical_routes(nginx, path):
    """Order classical certificates for names reachable on an auto listener."""
    path.mkdir()
    (path / "logs").mkdir()
    (path / "store").mkdir(mode=0o700)
    conf, log = path / "nginx.conf", path / "error.log"
    log.touch()
    cert, key, tls = pq_live_ca_tls(path)
    mixed = "mixed.example.test"
    names = (NAME, OTHER, THIRD, DEAD, mixed)

    def factory(*args):
        ca = LiveChallengeCA(*args, tls=tls)
        ca.validator_port = auto_port
        return ca

    with socket.socket() as primary, socket.socket() as secondary:
        primary.bind(("127.0.0.1", 0))
        secondary.bind(("127.0.0.1", 0))
        strict_port, auto_port = primary.getsockname()[1], secondary.getsockname()[1]
        with running_ca(
            path, "auto-tls-alpn-order", cert, key, names, factory=factory
        ) as ca:
            conf.write_text(
                f"""
daemon off;
master_process off;
pid {path}/nginx.pid;
error_log {log} debug;
events {{ worker_connections 64; }}
http {{
    ssl_protocols TLSv1.3;
    autocert_ca {ca.base}/directory;
    autocert_ca_trusted_certificate {cert};
    autocert_ca_issuance_certificate {cert};
    autocert_store_path {path}/store;
    autocert_challenge tls-alpn-01;
    autocert_profile {CLASSIC};

    server {{
        listen 127.0.0.1:{strict_port} ssl;
        server_name {" ".join(names)};
        autocert on;
        autocert_pqc require;
    }}
    server {{
        listen 127.0.0.1:{auto_port} ssl default_server;
        server_name "";
        autocert on;
    }}
    server {{
        listen 127.0.0.1:{auto_port} ssl;
        server_name {OTHER};
        autocert on;
        autocert_pqc require;
    }}
    server {{
        listen 127.0.0.1:{auto_port} ssl;
        server_name {THIRD};
        autocert off;
        ssl_certificate {cert};
        ssl_certificate_key {key};
    }}
    server {{
        listen 127.0.0.1:{auto_port} ssl;
        server_name {DEAD};
        autocert on;
        ssl_reject_handshake on;
    }}
    server {{
        listen 127.0.0.1:{auto_port} ssl;
        server_name {mixed};
        autocert on;
        autocert_pqc auto;
    }}
}}
""",
                encoding="ascii",
            )
            primary.close()
            secondary.close()
            proc = subprocess.Popen(
                [nginx, "-p", str(path), "-c", str(conf), "-e", str(log)],
                stdout=subprocess.DEVNULL,
            )
            try:
                wait_for(
                    lambda: PQ_SWEEP_DONE in log.read_text(),
                    proc,
                    ca,
                    log,
                    "classical route fixture did not finish its first sweep",
                )
                assert {name for name, _ in ca.classic_orders} == {NAME, mixed}, (
                    "classical orders must match the auto default and exact routes",
                    ca.classic_orders,
                )
                assert ca.created == ca.finalized == ca.downloads == [CLASSIC] * 2
                issued = next(
                    o["leaf"] for o in ca.orders.values() if o["name"] == NAME
                )
                _, peer = pq_fixture_peer(auto_port, NAME, "P-256")
                assert pem_der(peer) == pem_der(issued)
            finally:
                stop_nginx(proc)
            drain_ca(ca)
            assert not ca.failures, ca.failures

    print("PASS classical orders on auto default and exact routes only")


def check_pq_classical_wildcard(nginx, path, *, mixed):
    """Keep a DNS-01 wildcard eligible for an ordinary managed listener."""
    path.mkdir()
    (path / "logs").mkdir()
    (path / "store").mkdir(mode=0o700)
    conf, log = path / "nginx.conf", path / "error.log"
    log.touch()
    cert, key, tls = pq_live_ca_tls(path)
    hooks = live_dns_hooks(path)
    wildcard = "*.example.test"

    def factory(*args):
        return LiveChallengeCA(*args, tls=tls)

    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(3)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        strict_port, secondary_port, plain_port = (
            sock.getsockname()[1] for sock in sockets
        )
        ca = stack.enter_context(
            running_ca(path, "auto-dns-order", cert, key, (wildcard,), factory=factory)
        )
        directory = f"{ca.base}/directory"
        conf.write_text(
            f"""
daemon off;
master_process off;
pid {path}/nginx.pid;
error_log {log} debug;
events {{ worker_connections 64; }}
http {{
    ssl_protocols TLSv1.3;
    autocert_ca {directory};
    autocert_ca_trusted_certificate {cert};
    autocert_ca_issuance_certificate {cert};
    autocert_store_path {path}/store;
    autocert_challenge dns-01;
    autocert_profile {CLASSIC};
    autocert_pqc_profile {directory} {PQ} ML-DSA-65;
    {hooks}

    server {{
        listen 127.0.0.1:{strict_port} ssl default_server;
        server_name {wildcard};
        autocert on;
        autocert_pqc require;
    }}
    server {{
        listen 127.0.0.1:{secondary_port} ssl;
        server_name "";
        autocert on;
        autocert_pqc {"auto" if mixed else "require"};
    }}
    server {{
        listen 127.0.0.1:{strict_port} ssl;
        server_name disabled.example.test;
        autocert off;
        ssl_certificate {tls[0]};
        ssl_certificate_key {tls[1]};
    }}
    server {{
        listen 127.0.0.1:{strict_port} ssl;
        server_name ~^reject;
        autocert on;
        ssl_reject_handshake on;
    }}
    server {{
        listen 127.0.0.1:{plain_port};
        server_name "";
        autocert on;
    }}
}}
""",
            encoding="ascii",
        )
        for sock in sockets:
            sock.close()
        proc = subprocess.Popen(
            [nginx, "-p", str(path), "-c", str(conf), "-e", str(log)],
            stdout=subprocess.DEVNULL,
        )
        try:
            wait_for(
                lambda: PQ_SWEEP_DONE in log.read_text(),
                proc,
                ca,
                log,
                "wildcard fixture did not finish its first sweep",
            )
            expected = [wildcard] if mixed else []
            assert [name for name, _ in ca.classic_orders] == expected, (
                "classical wildcard orders must match ordinary TLS availability",
                expected,
                ca.classic_orders,
            )
            assert ca.created == ca.finalized == ca.downloads == [CLASSIC] * mixed
            assert not ca.pq_names, ca.pq_names
            if mixed:
                assert not (path / "dns-record").exists()
                assert (path / "dns-removed").read_text() == ca.dns_record
                _, peer = pq_fixture_peer(secondary_port, NAME, "P-256")
                assert pem_der(peer) == pem_der(ca.orders[0]["leaf"])
        finally:
            stop_nginx(proc)
        drain_ca(ca)
        assert not ca.failures, ca.failures

    outcome = "issued and served on the auto listener" if mixed else "skipped"
    print(f"PASS classical wildcard {outcome}")


def check_pq_strict_lifecycle(nginx, path):
    """Exercise the same local snapshot across restart and graceful reload."""
    path.mkdir(parents=True)
    (path / "logs").mkdir()
    (path / "store").mkdir(mode=0o700)
    credential = pq_select_chain(path, "Lifecycle Root", "lifecycle")
    plant_pq_standalone_snapshot(path, NAME, *credential)
    root, leaf, _ = credential
    ordinary, ordinary_key = path / "ordinary.pem", path / "ordinary.key"
    openssl(
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-keyout", ordinary_key, "-out", ordinary, "-days", 1,
        "-subj", f"/CN={THIRD}", "-addext", f"subjectAltName=DNS:{THIRD}",
    )  # fmt: skip
    plant_classical_certificate(path, (THIRD,), ordinary, ordinary_key)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    conf, log = path / "lifecycle.conf", path / "lifecycle.log"
    log.touch()

    def configure(marker):
        worker_user = "user root;" if os.geteuid() == 0 else ""
        conf.write_text(
            f"""
daemon off;
{worker_user}
pid {path}/nginx.pid;
error_log {log} notice;
events {{ worker_connections 64; }}
http {{
    ssl_protocols TLSv1.3;
    ssl_session_cache off;
    ssl_session_tickets off;
    ssl_certificate {ordinary};
    ssl_certificate_key {ordinary_key};
    autocert_store_path {path}/store;
    autocert_ca https://127.0.0.1:9/directory;
    autocert_ca_trusted_certificate {unrelated_trust(path)};
    server {{
        listen 127.0.0.1:{port} ssl default_server;
        server_name {NAME} {OTHER};
        autocert on;
        autocert_pqc require;
        return 200 "strict {marker}";
    }}
    server {{
        listen 127.0.0.1:{port} ssl;
        server_name {THIRD};
        autocert on;
        autocert_pqc auto;
        return 200 "classical {marker}";
    }}
}}
""",
            encoding="ascii",
        )

    def start():
        return subprocess.Popen(
            [nginx, "-p", str(path), "-c", str(conf), "-e", str(log)],
            stdout=subprocess.DEVNULL,
        )

    def worker_count():
        return log.read_text().count("start worker process ")

    def ready(child, previous, log_start):
        wait_for(lambda: worker_count() > previous, child, None, log, "new worker")
        wait_for(
            lambda: ACME_REFUSED in log.read_text()[log_start:],
            child,
            None,
            log,
            "ACME isolation",
        )

    def verify(phase, marker):
        result = pq_strict_client(
            port, NAME, root, groups="X25519MLKEM768", advertise=root
        )
        pq_strict_verify(
            result, f"lifecycle strict {phase}", leaf,
            b"Negotiated TLS1.3 group: X25519MLKEM768", "mldsa65",
            f"strict {marker}".encode(), exact_body=True,
        )  # fmt: skip
        result = pq_strict_client(port, THIRD, ordinary, groups="P-256")
        pq_strict_verify(
            result, f"lifecycle classical {phase}", ordinary,
            b"Peer Temp Key: ECDH, prime256v1, 256 bits", "ecdsa_secp256r1_sha256",
            f"classical {marker}".encode(), exact_body=True,
        )  # fmt: skip
        result = pq_strict_client(
            port, OTHER, ordinary, groups="X25519MLKEM768", advertise=root
        )
        pq_strict_reject(
            result, f"lifecycle missing {phase}", b"alert read:fatal:internal error"
        )
        assert b"-----BEGIN CERTIFICATE-----" not in result.stdout

    configure("initial")
    log_start = len(log.read_text())
    child = start()
    try:
        ready(child, 0, log_start)
        verify("initial", "initial")
        previous, old_pid = worker_count(), child.pid
        stop_nginx(child)
        assert child.poll() is not None, "old master did not exit"
        log_start = len(log.read_text())
        child = start()
        assert child.pid != old_pid, "restart reused master process"
        ready(child, previous, log_start)
        verify("restarted", "initial")
        previous = worker_count()
        old_worker = re.findall(r"start worker process (\d+)", log.read_text())[-1]
        configure("reloaded")
        log_start = len(log.read_text())
        os.kill(child.pid, signal.SIGHUP)
        ready(child, previous, log_start)
        wait_for(
            lambda: pq_lifecycle_worker_exited(log.read_text(), log_start, old_worker),
            child, None, log, "old worker did not exit",
        )  # fmt: skip

        def reloaded():
            result = pq_strict_client(port, THIRD, ordinary, groups="P-256")
            return b"classical reloaded" in result.stdout

        wait_for(reloaded, child, None, log, "new configuration not serving")
        verify("reloaded", "reloaded")
    finally:
        stop_nginx(child)


def check_pq_strict_credentials(nginx, path, source, client_ca, client_ca_key):
    """PQC-14d: configured fallback sources and independent callback outcomes."""
    path.mkdir(parents=True)
    (path / "logs").mkdir()
    (path / "store").mkdir(mode=0o700)
    credential = pq_select_chain(
        path, "Credentials Root", "server", san=f"DNS:{NAME},DNS:{THIRD}"
    )
    plant_pq_standalone_snapshot(path, NAME, *credential)
    pq_root, pq_leaf, _ = credential

    fallback = path / "fallback.pem"
    fallback_key = path / "fallback.key"
    cert_config = ""
    if source != "bootstrap":
        openssl(
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-keyout", fallback_key, "-out", fallback, "-days", 1,
            "-subj", f"/CN={OTHER}", "-addext", f"subjectAltName=DNS:{OTHER}",
        )  # fmt: skip
        plant_classical_certificate(path, (OTHER,), fallback, fallback_key)
        cert_config = f"ssl_certificate {fallback}; ssl_certificate_key {fallback_key};"

    client = untrusted_client = None
    client_config = ""
    if source == "inherited":
        client_cert, client_key = path / "client.pem", path / "client.key"
        csr, ext = path / "client.csr", path / "client.ext"
        ext.write_text("extendedKeyUsage=clientAuth\n", encoding="ascii")
        openssl(
            "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-keyout", client_key, "-out", csr, "-subj", "/CN=Fixture Client",
        )  # fmt: skip
        openssl(
            "x509", "-req", "-in", csr, "-CA", client_ca, "-CAkey", client_ca_key,
            "-out", client_cert, "-extfile", ext, "-set_serial", 1, "-days", 1,
        )  # fmt: skip
        client = (client_cert, client_key)
        untrusted_cert, untrusted_key = path / "untrusted.pem", path / "untrusted.key"
        openssl(
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-keyout", untrusted_key, "-out", untrusted_cert, "-days", 1,
            "-subj", "/CN=Untrusted Fixture Client",
            "-addext", "extendedKeyUsage=clientAuth",
        )  # fmt: skip
        untrusted_client = (untrusted_cert, untrusted_key)
        client_config = f"ssl_client_certificate {client_ca}; ssl_verify_client on;"

    with socket.socket() as primary, socket.socket() as secondary:
        primary.bind(("127.0.0.1", 0))
        secondary.bind(("127.0.0.1", 0))
        strict_port, auto_port = primary.getsockname()[1], secondary.getsockname()[1]

    keyauth = "fixture-token.0123456789abcdef0123456789abcdef0123456789ab"
    alpn_config = reject_vhost = ""
    if source == "static":
        plant_pq_standalone_snapshot(path, THIRD, *credential)
        alpn_config = (
            f"autocert_challenge tls-alpn-01; autocert_test_alpn {NAME} {keyauth};"
        )
        reject_vhost = f"""
    server {{
        listen 127.0.0.1:{strict_port} ssl;
        server_name {THIRD};
        {cert_config}
        autocert on;
        autocert_pqc require;
        ssl_reject_handshake on;
        return 200 "rejected server";
    }}
"""

    local_cert = cert_config if source == "static" else ""
    inherited_cert = cert_config if source == "inherited" else ""
    body = f"strict {source}"
    response = f"{body} $ssl_client_verify" if client else body
    conf, log = path / "credentials.conf", path / "credentials.log"
    log.touch()
    conf.write_text(
        f"""
daemon off;
master_process off;
pid {path}/credentials.pid;
error_log {log} debug;
events {{ worker_connections 64; }}
http {{
    ssl_protocols TLSv1.3;
    ssl_session_cache off;
    ssl_session_tickets off;
    {inherited_cert}
    autocert_store_path {path}/store;
    autocert_ca https://127.0.0.1:9/directory;
    autocert_ca_trusted_certificate {unrelated_trust(path)};
    {alpn_config}
    server {{
        listen 127.0.0.1:{strict_port} ssl default_server;
        server_name {NAME} {OTHER};
        {local_cert}
        {client_config}
        autocert on;
        autocert_pqc require;
        return 200 "{response}";
    }}
    server {{
        listen 127.0.0.1:{auto_port} ssl default_server;
        server_name {OTHER};
        {local_cert}
        autocert on;
        autocert_pqc auto;
        return 200 "auto {source}";
    }}
    {reject_vhost}
}}
""",
        encoding="ascii",
    )

    hybrid = "X25519MLKEM768"
    hybrid_line = f"Negotiated TLS1.3 group: {hybrid}".encode()
    label = f"pq-strict-credentials {source}"
    child = subprocess.Popen(
        [nginx, "-p", str(path), "-c", str(conf), "-e", str(log)],
        stdout=subprocess.DEVNULL,
    )
    try:
        wait_for(
            lambda: ACME_REFUSED in log.read_text(),
            child, None, log, "ACME isolation check did not become ready",
        )  # fmt: skip

        result = pq_strict_client(
            strict_port, NAME, pq_root, groups=hybrid, advertise=pq_root, client=client
        )
        expected = f"{body} SUCCESS" if client else body
        pq_strict_verify(
            result, label, pq_leaf, hybrid_line, "mldsa65", expected.encode()
        )

        # OTHER has no PQ snapshot. In the bootstrap variant it also has no
        # classical certificate, so the self-signed leaf has CN=localhost.
        if source == "bootstrap":
            _, peer = pq_fixture_peer(auto_port, OTHER, "P-256")
            fallback.write_bytes(peer)
            names, _ = openssl("x509", "-noout", "-subject", "-issuer", data=peer)
            assert names == b"subject=CN=localhost\nissuer=CN=localhost\n", names
            openssl("verify", "-check_ss_sig", "-CAfile", fallback, fallback)
            assert (
                f'no usable cert for "{OTHER}", keeping bootstrap cert'
                in log.read_text()
            )
            print(f"PASS {label} auto: served self-signed localhost bootstrap")
        else:
            result = pq_strict_client(auto_port, OTHER, fallback, groups="P-256")
            pq_strict_verify(
                result, f"{label} auto", fallback,
                b"Peer Temp Key: ECDH, prime256v1, 256 bits",
                "ecdsa_secp256r1_sha256", f"auto {source}".encode(),
            )  # fmt: skip

        result = pq_strict_client(
            strict_port,
            OTHER,
            fallback,
            groups=hybrid,
            advertise=pq_root,
            client=client,
        )
        pq_strict_reject(
            result, f"{label} no snapshot", b"alert read:fatal:internal error"
        )
        assert b"-----BEGIN CERTIFICATE-----" not in result.stdout, label

        if client:
            for kind, cert_pair, message in (
                ("missing", None, b"No required SSL certificate was sent"),
                ("untrusted", untrusted_client, b"The SSL certificate error"),
            ):
                result = pq_strict_client(
                    strict_port, NAME, pq_root, groups=hybrid,
                    advertise=pq_root, client=cert_pair,
                )  # fmt: skip
                pq_strict_verify(
                    result, f"{label} {kind} client cert", pq_leaf, hybrid_line,
                    "mldsa65", message, status=400,
                )  # fmt: skip
        if source == "static":
            result = pq_strict_client(
                strict_port, THIRD, pq_root, groups=hybrid, advertise=pq_root
            )
            pq_strict_reject(
                result,
                f"{label} ssl_reject_handshake",
                b"alert read:fatal:unrecognized name",
            )
            assert b"-----BEGIN CERTIFICATE-----" not in result.stdout, label
            wait_for(
                lambda: "autocert: seeded test tls-alpn-01 cert" in log.read_text(),
                child, None, log, "TLS-ALPN fixture was not seeded",
            )  # fmt: skip
            check_pq_seeded_alpn(strict_port, keyauth)
    finally:
        stop_nginx(child)


def pq_hot_snapshot(path, valid, label, not_after=None):
    """Swap in a fresh self-signed ML-DSA-65 leaf and key for NAME."""
    key, leaf = path / f"{label}.key", path / f"{label}.pem"
    window = ["-days", 1]
    if not_after is not None:
        window = [
            "-not_before",
            pq_hot_stamp(not_after - 3600),
            "-not_after",
            pq_hot_stamp(not_after),
        ]
    openssl(
        "req",
        "-x509",
        "-newkey",
        "ML-DSA-65",
        "-nodes",
        "-keyout",
        key,
        "-out",
        leaf,
        "-subj",
        f"/CN={NAME}",
        "-addext",
        f"subjectAltName=DNS:{NAME}",
        *window,
    )
    return pq_snapshot_rebuild(valid, chain=leaf.read_bytes(), key=key.read_bytes())


def pq_hot_stamp(when):
    stamp = datetime.datetime.fromtimestamp(when, datetime.timezone.utc)
    return stamp.strftime("%Y%m%d%H%M%SZ")


def check_pq_hot(path, ca, nginx_args, proc):
    """PQC-10b: the PQ slot follows replacement, removal, expiry and reload."""
    snapshot = pq_snapshot(path)
    wait_for(
        lambda: PQ_VALIDATED in (path / "error.log").read_text(),
        proc,
        ca,
        path / "error.log",
        "standalone snapshot was not published",
    )
    stop_nginx_checked(proc, ca)
    valid = snapshot.read_bytes()
    chain = (path / "store" / NAME / "fullchain.pem").read_bytes()
    fresh = pq_hot_snapshot(path, valid, "fresh")
    assert len(fresh) != len(valid), "generations must differ in size"
    # A serve-only instance: no PQ order, so only the cache touches .pqc.
    config = re.sub(
        r"autocert_pqc_profile [^;]*;", "", (path / "nginx.conf").read_text()
    )
    assert "autocert_pqc" not in config and config.count("autocert on;") == 1
    # A master_process-off reload leaves the listener without an accept
    # handler, so reload through a master and a fresh worker process.
    assert config.count("master_process off;") == 1
    config = config.replace("master_process off;", "master_process on;\nuser root;")
    log, sock, conf = path / "hot.log", path / "hot.sock", path / "hot.conf"
    conf.write_text(
        config.replace(str(path / "nginx.pid"), str(path / "hot.pid"))
        .replace(str(path / "nginx.sock"), str(sock))
        .replace(str(path / "error.log"), str(log)),
        encoding="ascii",
    )
    loaded = f'loaded PQ standalone snapshot for "{NAME}" ('
    ignored = f'ignoring PQ standalone snapshot for "{NAME}": '
    unchanged = f'PQ standalone snapshot for "{NAME}" unchanged'
    replaced = f'PQ standalone snapshot for "{NAME}" replaced while opening'
    dropped = f'dropped PQ standalone snapshot for "{NAME}": file removed'
    purged = f'purged expired PQ standalone snapshot for "{NAME}"'
    retired = " exited with code 0"
    mark = [0]

    def publish(data, name="fixture.tmp"):
        staged = snapshot.with_name(name)
        staged.write_bytes(data)
        staged.chmod(0o600)
        staged.replace(snapshot)

    def sizes(text):
        return [int(n) for n in re.findall(re.escape(loaded) + r"(\d+) bytes", text)]

    def handshake(wait=1.1):
        # cert_cb refreshes a name at most once per second: wait for a new one.
        time.sleep(wait)
        classical_tls(sock, ca, chain)
        data = log.read_bytes()
        segment, mark[0] = data[mark[0] :], len(data)
        return segment.decode("utf-8", "replace")

    def events(text):
        return [
            line.split("autocert: ", 1)[-1]
            for line in text.splitlines()
            if "PQ" in line
        ]

    def reload(count):
        # The old worker must be gone so the new, cold one takes the handshake.
        child.send_signal(signal.SIGHUP)
        wait_for(
            lambda: log.read_bytes().decode("utf-8", "replace").count(retired) == count,
            child,
            ca,
            log,
            "reload did not retire the old worker",
        )

    publish(valid)
    child = subprocess.Popen(
        [*nginx_args[:3], "-c", str(conf), "-e", str(log)], stdout=subprocess.DEVNULL
    )
    try:
        wait_for(lambda: unix_listening(sock), child, ca, log, "listener not ready")
        seg = handshake(0)
        assert sizes(seg) == [len(valid)], f"cold: {events(seg)}"
        print("PASS pq-hot cold: snapshot loaded on the first handshake")

        seg = handshake()
        assert unchanged in seg and loaded not in seg, f"unchanged: {events(seg)}"
        assert ignored not in seg, f"unchanged: {events(seg)}"
        print("PASS pq-hot unchanged: one stat, no read")

        publish(fresh)
        seg = handshake()
        assert sizes(seg) == [len(fresh)], f"replace: {events(seg)}"
        print("PASS pq-hot replace: new generation adopted")

        publish(fresh[:-1])
        seg = handshake()
        assert ignored + "byte counts do not match the file size" in seg, (
            f"corrupt: {events(seg)}"
        )
        assert loaded not in seg, f"corrupt: adopted {events(seg)}"
        seg = handshake()
        assert unchanged in seg and ignored not in seg, f"corrupt: {events(seg)}"
        print("PASS pq-hot corrupt: rejected once, not re-read")

        snapshot.unlink()
        seg = handshake()
        # Only a held generation logs the drop: the corrupt file kept it.
        assert dropped in seg, f"removal: {events(seg)}"
        seg = handshake()
        assert f'no PQ standalone snapshot for "{NAME}"' in seg, (
            f"removal: {events(seg)}"
        )
        assert dropped not in seg, f"removal: {events(seg)}"
        print("PASS pq-hot removal: last good kept through corruption, then dropped")

        publish(valid)
        seg = handshake()
        assert sizes(seg) == [len(valid)], f"republish: {events(seg)}"
        reload(1)
        seg = handshake(0.2)
        # The file is unchanged, so only a cold cache reads it again.
        assert sizes(seg) == [len(valid)], f"reload: {events(seg)}"
        print("PASS pq-hot reload: the reloaded cache starts cold and reloads")

        not_after = int(time.time()) + 6
        short = pq_hot_snapshot(path, valid, "short", not_after)
        publish(short)
        seg = handshake()
        assert sizes(seg) == [len(short)], f"expiry: {events(seg)}"
        time.sleep(max(0.0, not_after + 1.2 - time.time()))
        seg = handshake(0)
        assert purged in seg and loaded not in seg, f"expiry: {events(seg)}"
        assert ignored not in seg, f"expiry: {events(seg)}"
        seg = handshake()
        assert unchanged in seg and ignored not in seg, f"expiry: {events(seg)}"
        assert purged not in seg, f"expiry: {events(seg)}"
        print("PASS pq-hot expiry: generation purged, expired file not re-read")

        # O_NOFOLLOW makes a symlink a transient open failure (ELOOP).
        target = path / "hot-target"
        target.write_bytes(valid)
        target.chmod(0o600)
        snapshot.unlink()
        snapshot.symlink_to(target)
        reload(2)
        seg = handshake(0.2)
        assert ignored + "open failed" in seg, f"transient: {events(seg)}"
        failures = 0
        for _ in range(4):
            seg = handshake()
            assert loaded not in seg, f"transient: {events(seg)}"
            failures += seg.count(ignored + "open failed")
        # Backoff: retried, but not on every refresh window.
        assert 1 <= failures < 4, f"transient: {failures} retries in 4 windows"
        publish(valid)
        for _ in range(12):
            seg = handshake()
            if loaded in seg:
                break
        assert sizes(seg) == [len(valid)], f"transient: {events(seg)}"
        print(f"PASS pq-hot transient: cold failure retried ({failures}/4), loaded")

        stop, errors, published = threading.Event(), [], []

        def writer():
            try:
                for data in itertools.cycle((valid, fresh)):
                    if stop.is_set():
                        return
                    publish(data, "race.tmp")
                    published.append(len(data))
                    time.sleep(0.01)
            except Exception as exc:  # noqa: BLE001 - reported below
                errors.append(exc)

        thread = threading.Thread(target=writer)
        race = ""
        thread.start()
        try:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                race += handshake(0.15)
        finally:
            stop.set()
            thread.join(timeout=5)
        assert not errors and not thread.is_alive(), errors
        race += handshake()
        seg = handshake()
        adopted = sizes(race)
        # A rename between the open and the fstat leaves the opened snapshot
        # with no link: retried next window, never a warning. Any warning
        # here (a content reject, a torn read) fails the race.
        rejects = [e for e in events(race + seg) if ignored in e]
        assert not rejects, f"race: {rejects[:3]}"
        assert len(adopted) >= 2, f"race: {adopted}"
        assert set(adopted) <= {len(valid), len(fresh)}, f"race: torn {adopted}"
        assert adopted[-1] == published[-1], f"race: {adopted[-3:]} {published[-1]}"
        assert unchanged in seg and loaded not in seg, f"race: {events(seg)}"
        print(
            f"PASS pq-hot race: {len(adopted)} adoptions over {len(published)} "
            f"atomic publishes, none torn, {race.count(replaced)} replaced "
            "while opening"
        )
        assert not ca.failures, ca.failures
    finally:
        stop_nginx(child)
    drain_ca(ca)
    assert_teardown_failures(ca)
    text = log.read_bytes().decode("utf-8", "replace")
    assert "[alert]" not in text and "[emerg]" not in text, events(text)[-6:]
    assert not ca.failures, ca.failures
    print("PASS pq-hot: replacement, removal, expiry, reload and transient retry")


PQ_NOT_DUE = re.compile(rf'ML-DSA-65 name "{re.escape(NAME)}" not due until (\d+)')
PQ_RENEW_DAY = 86400


def pq_renew_header(data):
    lines = data.partition(b"\n\n")[0].decode("ascii").split("\n")
    return dict(line.split("=", 1) for line in lines[1:])


def pq_renew_epoch(value):
    return int(
        datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
        .replace(tzinfo=datetime.timezone.utc)
        .timestamp()
    )


def pq_renew_stamp(when):
    stamp = datetime.datetime.fromtimestamp(when, datetime.timezone.utc)
    return stamp.strftime("%Y-%m-%dT%H:%M:%SZ")


def pq_renew_next(text, not_after, lifetime):
    """The logged next renewal time: W = L/3 (capped), jitter <= W/10."""
    found = PQ_NOT_DUE.findall(text)
    assert found, "no PQ not-due decision was logged"
    window = min(lifetime // 3, 30 * PQ_RENEW_DAY)
    due = int(found[-1])
    assert not_after - window - window // 10 <= due <= not_after - window, (
        due,
        not_after,
        window,
    )
    return due


def check_pq_renew(path, ca, nginx_args, proc, cleanup):
    """PQC-11a: the stored snapshot's lifetime schedules PQ renewal."""
    log = path / "error.log"
    snapshot = pq_snapshot(path)

    def validated():
        return log.read_text().count(PQ_VALIDATED)

    wait_for(lambda: validated() == 1, proc, ca, log, "first PQ order not validated")
    first = snapshot.read_bytes()
    fields = pq_renew_header(first)
    not_after = ca.renew_not_after
    assert pq_renew_epoch(fields["not_after"]) == not_after, fields
    assert not_after - pq_renew_epoch(fields["not_before"]) == 600, fields
    # L = 600s: the 300s margin, not W = 200s, sets the renewal time.
    renew_at = not_after - 300
    # Renewal: 429 Retry-After 7, then a 5xx (backoff 5 << 1), then success.
    wait_for(
        lambda: validated() == 2,
        proc,
        ca,
        log,
        "short-lived PQ snapshot was not renewed",
        timeout=60,
    )
    arrivals = ca.renew_arrivals
    # Failed renewals left the served snapshot in place.
    assert [sha for _, sha in arrivals] == [None, *[sha256(first)] * 3], arrivals
    times = [when for when, _ in arrivals]
    assert renew_at - 1 <= times[1] < not_after, (times, renew_at)
    assert times[2] - times[1] > 6, ("Retry-After not honoured", times)
    assert times[3] - times[2] > 9, ("second backoff step not taken", times)
    assert ca.created == [CLASSIC, PQ, PQ], ca.created
    renewed = snapshot.read_bytes()
    assert renewed != first, "renewal did not replace the snapshot"
    fields = pq_renew_header(renewed)
    renewed_after = pq_renew_epoch(fields["not_after"])
    lifetime = renewed_after - pq_renew_epoch(fields["not_before"])
    assert lifetime == 2 * PQ_RENEW_DAY, fields
    renewed_after = pq_renew_epoch(fields["chain_not_after"])
    lifetime = renewed_after - pq_renew_epoch(fields["not_before"])
    wait_for(
        lambda: (
            "scheduler sweep completed" in log.read_text().rpartition(PQ_VALIDATED)[2]
        ),
        proc,
        ca,
        log,
        "scheduler did not rearm after the renewal",
    )
    pq_renew_next(log.read_text(), renewed_after, lifetime)
    assert len(ca.pq_names) == 4, ca.pq_names
    print(
        "PASS pq-renew: short PQ snapshot renewed at its margin through 429 and 5xx",
        flush=True,
    )

    # A restarted worker reads the stored lifetime instead of re-ordering.
    stop_nginx_checked(proc, ca)
    now = int(time.time())
    fresh_after = now + 90 * PQ_RENEW_DAY
    # A real leaf with those dates: worker 0 checks the content too.
    key, leaf = path / "fresh.key", path / "fresh.pem"
    key.write_bytes(pq_snapshot_payload(renewed)[1])
    openssl(
        "req", "-x509", "-key", key, "-out", leaf, "-subj", f"/CN={NAME}",
        "-addext", f"subjectAltName=DNS:{NAME}",
        "-not_before", pq_hot_stamp(now), "-not_after", pq_hot_stamp(fresh_after),
    )  # fmt: skip
    snapshot.write_bytes(
        pq_snapshot_rebuild(
            renewed,
            chain=leaf.read_bytes(),
            not_before=pq_renew_stamp(now),
            not_after=pq_renew_stamp(fresh_after),
            chain_not_after=pq_renew_stamp(fresh_after),
        )
    )
    start = len(log.read_text())
    proc = subprocess.Popen(nginx_args, stdout=subprocess.DEVNULL)
    cleanup.callback(stop_nginx, proc)
    wait_for(
        lambda: (
            "scheduler sweep completed" in log.read_text()[start:]
            and PQ_NOT_DUE.search(log.read_text()[start:])
        ),
        proc,
        ca,
        log,
        "restarted worker did not judge the stored PQ snapshot",
    )
    assert len(ca.pq_names) == 4, ("restart re-ordered a fresh name", ca.pq_names)
    pq_renew_next(log.read_text()[start:], fresh_after, 90 * PQ_RENEW_DAY)
    assert ca.created == [CLASSIC, PQ, PQ], ca.created
    assert not ca.failures, ca.failures
    print(
        "PASS pq-renew restart: a fresh stored snapshot is not re-ordered", flush=True
    )


def pq_snapshot_payload(data):
    """The stored (chain, key) bytes."""
    header, _, payload = data.partition(b"\n\n")
    lines = header.decode("ascii").split("\n")[1:]
    split = int(dict(line.split("=", 1) for line in lines)["chain_bytes"])
    return payload[:split], payload[split:]


def check_pq_store_damaged(path, ca, nginx_args, proc, cleanup):
    """A damaged key under a valid header is ordered again, with backoff."""
    log = path / "error.log"
    snapshot = pq_snapshot(path)
    wait_for(
        lambda: PQ_VALIDATED in log.read_text(),
        proc,
        ca,
        log,
        "first PQ order not validated",
    )
    stop_nginx_checked(proc, ca)
    valid = snapshot.read_bytes()
    key = pq_snapshot_payload(valid)[1]
    begin = len(valid) - len(key) + key.index(b"\n") + 1
    damaged = valid[:begin] + b"#" * 32 + valid[begin + 32 :]
    assert len(damaged) == len(valid) and damaged != valid
    snapshot.write_bytes(damaged)
    assert ca.created == [CLASSIC, PQ], ca.created

    start = len(log.read_text())
    proc = subprocess.Popen(nginx_args, stdout=subprocess.DEVNULL)
    cleanup.callback(stop_nginx, proc)
    wait_for(
        lambda: PQ_VALIDATED in log.read_text()[start:],
        proc,
        ca,
        log,
        "the damaged PQ snapshot was not replaced",
        timeout=60,
    )
    notes = log.read_text()[start:]
    assert "is not usable for renewal (malformed private key)" in notes, notes
    assert notes.count("ML-DSA-65 order failed") == 2, notes
    check_pq_backoff(ca, log)
    stored = snapshot.read_bytes()
    assert stored not in (valid, damaged), "the damaged snapshot is still stored"
    chain, key = pq_snapshot_payload(stored)
    assert spki_sha256(cert_pem=chain) == spki_sha256(key_pem=key)

    # Later sweeps accept the new file.
    done = log.read_text().rindex(PQ_VALIDATED)
    wait_for(
        lambda: PQ_NOT_DUE.search(log.read_text()[done:]),
        proc,
        ca,
        log,
        "no sweep judged the new PQ snapshot",
    )
    time.sleep(6)
    assert "is not usable for renewal" not in log.read_text()[done:]
    assert ca.pq_damaged == 3 and len(ca.pq_retries) == 2, ca.pq_retries
    assert ca.created == ca.finalized == ca.downloads == [CLASSIC, PQ, PQ], ca.created
    assert not ca.failures, ca.failures
    print("PASS pq-store-damaged: ordered again through two failures", flush=True)


PQ_SWEEP_DONE = "autocert: scheduler sweep completed"
LOG_PID = re.compile(r"\] (\d+)#\d+: ")


def log_pids(text, needle):
    """Pids of the error-log lines that contain needle."""
    pids = []
    for line in text.splitlines():
        if needle in line:
            match = LOG_PID.search(line)
            assert match, ("error-log line without a PID prefix", line)
            pids.append(int(match.group(1)))
    return pids


def check_pq_renew_multiworker(path, ca, nginx_args, proc, cleanup):
    """PQC-11 "dubbele timer": two workers renew a due PQ snapshot once."""
    log = path / "error.log"
    snapshot = pq_snapshot(path)
    wait_for(
        lambda: PQ_VALIDATED in log.read_text(),
        proc,
        ca,
        log,
        "seed PQ order not validated",
    )
    stop_nginx_checked(proc, ca)
    assert ca.created == [CLASSIC, PQ], ca.created
    seeded = snapshot.read_bytes()
    pq_store_due(snapshot)
    config = (path / "nginx.conf").read_text()
    assert config.count("master_process off;") == 1
    conf = path / "multiworker.conf"
    conf.write_text(
        config.replace(
            "master_process off;",
            "master_process on;\nworker_processes 2;\nuser root;",
        ),
        encoding="ascii",
    )
    start = len(log.read_text())
    master = subprocess.Popen(
        [*nginx_args[:3], "-c", str(conf), "-e", str(log)], stdout=subprocess.DEVNULL
    )
    cleanup.callback(stop_nginx, master)

    def segment():
        return log.read_text()[start:]

    wait_for(
        lambda: PQ_VALIDATED in segment(),
        master,
        ca,
        log,
        "due PQ snapshot was not renewed",
        timeout=30,
    )
    # Past the renewal point: the driver timer fires twice more (5s test
    # floor), so a second armed worker would have seen the due name too.
    wait_for(
        lambda: segment().rpartition(PQ_VALIDATED)[2].count(PQ_SWEEP_DONE) >= 2,
        master,
        ca,
        log,
        "scheduler did not sweep twice after the renewal",
        timeout=30,
    )
    text = segment()
    workers = [int(pid) for pid in re.findall(r"start worker process (\d+)", text)]
    assert len(set(workers)) == 2, ("two workers did not start", workers)
    assert not re.search(r"worker process \d+ exited", text), (
        "a worker exited during the renewal window"
    )
    for pid in workers:
        os.kill(pid, 0)
    owners = log_pids(text, "autocert: acquired driver lock")
    assert len(owners) == 1 and owners[0] in workers, (owners, workers)
    sweepers = set(log_pids(text, PQ_SWEEP_DONE))
    assert sweepers == set(owners), ("driver timer ran outside its owner", sweepers)
    assert text.count(PQ_VALIDATED) == 1, "renewed PQ credential stored twice"
    assert ca.pq_names == [NAME, NAME], ca.pq_names
    assert ca.created == [CLASSIC, PQ, PQ], ca.created
    renewed = snapshot.read_bytes()
    assert renewed != seeded, "renewal did not replace the snapshot"
    fields = pq_renew_header(renewed)
    assert (fields["identifier"], fields["profile"]) == (NAME, PQ), fields
    assert fields["variant"] == "standalone", fields
    payload = renewed.partition(b"\n\n")[2]
    assert payload[: int(fields["chain_bytes"])] == ca.orders[2]["leaf"], (
        "stored snapshot is not the single renewal's certificate"
    )
    renewed_after = pq_renew_epoch(fields["not_after"])
    lifetime = renewed_after - pq_renew_epoch(fields["not_before"])
    assert lifetime == 2 * PQ_RENEW_DAY, fields
    renewed_after = pq_renew_epoch(fields["chain_not_after"])
    lifetime = renewed_after - pq_renew_epoch(fields["not_before"])
    pq_renew_next(text, renewed_after, lifetime)
    stop_nginx_checked(master, ca)
    assert ca.pq_names == [NAME, NAME], ca.pq_names
    assert not ca.failures, ca.failures
    print("PASS pq-renew-multiworker: two workers, one PQ renewal newOrder", flush=True)


def ari_cert_id(leaf):
    """RFC 9773 4.1: base64url(AKI keyIdentifier) "." base64url(serial)."""
    text, _ = openssl(
        "x509", "-noout", "-serial", "-ext", "authorityKeyIdentifier", data=leaf
    )
    text = text.decode()
    keyid = re.search(r"^\s+((?:[0-9A-F]{2}:)+[0-9A-F]{2})\s*$", text, re.MULTILINE)
    serial = re.search(r"^serial=([0-9A-F]+)$", text, re.MULTILINE)
    assert keyid and serial, text
    raw = bytes.fromhex(serial.group(1))
    if raw[0] & 0x80:
        raw = b"\0" + raw
    return b64url(bytes.fromhex(keyid.group(1).replace(":", ""))) + "." + b64url(raw)


ARI_USABLE = "no usable renewal hint"
# Only the accepted-hint notice has this tail; the "for another certificate;
# dropped" notice does not.
ARI_ACCEPTED = '": window '
# PQC-11c debug line at each snapshot (re)bind; RETRY_MIN mirrors
# NGX_AUTOCERT_ARI_RETRY_MIN (src/ngx_autocert_ari.h).
ARI_NEXT = re.compile(
    rf'ML-DSA-65 name "{re.escape(NAME)}" renewalInfo not before (\d+)'
)
ARI_RETRY_MIN = 3600


def ari_client_closed(sock):
    """True only on a real peer close (EOF); the GET sent no body.

    Readability alone is not a close: a TLS socket can be readable for a
    non-application record, so a TLS socket is read non-blocking and only
    EOF or a closed descriptor counts. Plain sockets use a MSG_PEEK EOF check.
    """
    try:
        ready, _, _ = select.select([sock], [], [], 0)
        if not ready:
            return False
        if not isinstance(sock, ssl.SSLSocket):
            return sock.recv(1, socket.MSG_PEEK) == b""
        timeout = sock.gettimeout()
        sock.settimeout(0.0)
        try:
            return sock.recv(1) == b""
        finally:
            sock.settimeout(timeout)
    except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError):
        return False
    except (
        ssl.SSLZeroReturnError,
        ssl.SSLEOFError,
        ConnectionError,
        OSError,
        ValueError,
    ):
        return True


ARI_TEARDOWN_BAD = (
    "exited on signal",
    "double free",
    "free():",
    "abort",
    "Segmentation",
    "corrupted",
    "[alert]",
)


def start_ari_master(path, nginx_args, cleanup):
    """Start nginx again as master and worker, on the same store and log."""
    log = path / "error.log"
    config = (path / "nginx.conf").read_text()
    assert config.count("master_process off;") == 1
    conf = path / "master.conf"
    conf.write_text(
        config.replace(
            "master_process off;",
            "master_process on;\nuser root;",
        ).replace(str(path / "nginx.pid"), str(path / "master.pid")),
        encoding="ascii",
    )
    master = subprocess.Popen(
        [*nginx_args[:3], "-c", str(conf), "-e", str(log)], stdout=subprocess.DEVNULL
    )
    cleanup.callback(stop_nginx, master)
    return master


def start_ari_held(path, ca, nginx_args, proc, cleanup):
    """Issue, restart as master and worker, and wait until the CA holds the
    worker's renewalInfo GET. Returns the master."""
    log = path / "error.log"
    cleanup.callback(ca.ari_release.set)
    wait_for(
        lambda: log.read_text().count(PQ_VALIDATED) == len(ca.names),
        proc,
        ca,
        log,
        "first PQ order not validated",
    )
    stop_nginx_checked(proc, ca)
    ca.ari_open = True
    # Phase boundary: the held GET must come from the master's worker. The CA
    # advertises renewalInfo only once ca.ari_open is set, so the standalone
    # process cannot leave a stale GET blocking the single-threaded CA.
    time.sleep(0.5)
    assert not ca.ari_gets, ("standalone process fetched renewalInfo", ca.ari_gets)
    # A graceful reload needs a master and a fresh worker process.
    master = start_ari_master(path, nginx_args, cleanup)
    wait_for(lambda: ca.ari_gets, master, ca, log, "no renewalInfo GET", timeout=40)
    # The held request: the CA serves one connection at a time, so no other
    # GET is read while this one is open.
    held = len(ca.ari_gets)
    assert held == 1, ca.ari_gets
    assert not ca.ari_done, "the GET was answered; nothing in flight"
    time.sleep(0.5)
    assert not ca.ari_closed, "the worker closed the GET before the reload"
    return master


def check_ari_teardown(path, ca, nginx_args, proc, cleanup):
    """PQC-11c: reload and shutdown with a renewalInfo GET in flight tear down clean."""
    log = path / "error.log"
    master = start_ari_held(path, ca, nginx_args, proc, cleanup)
    held = len(ca.ari_gets)
    mark = len(log.read_bytes())

    def since():
        return log.read_bytes()[mark:].decode("utf-8", "replace")

    master.send_signal(signal.SIGHUP)
    wait_for(
        lambda: "start worker process" in since(),
        master,
        ca,
        log,
        "reload did not start a new worker",
        timeout=20,
    )
    # The held GET keeps the draining worker alive: a graceful exit would
    # wait out the 30s request timeout, so end it with a fast shutdown. The
    # old and the reloaded worker both exit through exit_process while their
    # renewalInfo request is still in flight.
    wait_for(
        lambda: "worker process is shutting down" in since(),
        master,
        ca,
        log,
        "old worker was not draining",
        timeout=20,
    )
    assert not ca.ari_done, "the GET was answered; nothing in flight"
    # An empty ari_closed only means the CA has not polled EOF yet. Show the
    # held request open right now: wait for a CA poll that began after this
    # probe and still found the connection up.
    probe = time.time()
    wait_for(
        lambda: ca.ari_alive.get(held, 0) > probe,
        master,
        ca,
        log,
        "the held GET was not shown open before the quit",
        timeout=5,
    )
    assert not ca.ari_closed, "the GET connection closed before the quit"
    # The 30s transport timeout cannot have closed it: a close that merely
    # follows an expired request would not show shutdown cancelling it.
    quit_at = time.time()
    age = quit_at - ca.ari_gets[held - 1][1]
    assert age < 25, ("harness timing error: the held GET is too old", age)
    assert not ca.failures, ca.failures
    master.send_signal(signal.SIGTERM)
    try:
        code = master.wait(timeout=20)
    except subprocess.TimeoutExpired:
        raise AssertionError(
            "master did not exit on term: " + since()[-1500:]
        ) from None
    exited_at = time.time()
    assert code == 0, (code, since()[-1500:])
    # The connection closed because nginx tore the worker down, not because
    # the test released the CA; release only afterwards.
    deadline = time.monotonic() + 10
    while not ca.ari_closed and time.monotonic() < deadline:
        time.sleep(0.05)
    assert ca.ari_closed, "the held GET connection was not closed at shutdown"
    # The first close is the held request's, after the quit and no later than
    # the master's exit (the CA polls every 50ms): a close seen after the
    # master left could be the release, a timeout or a later process exit.
    # Worker exit closes the socket as well, so this ties the close to the
    # shutdown without separating cancellation from process exit.
    assert ca.ari_closed_req[0] == held, (ca.ari_closed_req, held)
    assert quit_at <= ca.ari_closed[0] <= exited_at + 0.5, (
        quit_at,
        ca.ari_closed[0],
        exited_at,
    )
    ca.ari_release.set()
    after = log.read_text()
    for bad in ARI_TEARDOWN_BAD:
        assert bad not in after, (bad, [x for x in after.splitlines() if bad in x])
    exits = since().count("exited with code 0")
    assert exits == 2, ("worker exits", exits, since()[-1500:])
    # The held GET was cut by shutdown: only transport errors are expected.
    drain_ca(ca)
    assert_teardown_failures(ca)
    assert ca.ari_gets and len(ca.pq_names) == 1, (ca.ari_gets, ca.pq_names)
    print(
        "PASS ari-teardown-inflight: reload and shutdown with the GET in flight",
        flush=True,
    )


def check_ari_quit(path, ca, nginx_args, proc, cleanup):
    """PQC-11c: a graceful QUIT lets a held renewalInfo GET finish, then stops
    with no further request of the CA."""
    log = path / "error.log"
    master = start_ari_held(path, ca, nginx_args, proc, cleanup)
    mark = len(log.read_bytes())

    def since():
        return log.read_bytes()[mark:].decode("utf-8", "replace")

    master.send_signal(signal.SIGQUIT)
    wait_for(
        lambda: "gracefully shutting down" in since(),
        master,
        ca,
        log,
        "worker was not draining",
        timeout=20,
    )
    # The drain waits for the request: show it still open, then answer it.
    probe = time.time()
    wait_for(
        lambda: ca.ari_alive.get(1, 0) > probe,
        master,
        ca,
        log,
        "the held GET was not shown open after the quit",
        timeout=5,
    )
    assert not ca.ari_closed and not ca.ari_done, "the GET did not stay open"
    assert master.poll() is None, "master left with the GET open"
    ca.ari_release.set()
    try:
        code = master.wait(timeout=20)
    except subprocess.TimeoutExpired:
        raise AssertionError("master did not quit: " + since()[-1500:]) from None
    after = log.read_text()
    assert code == 0, (code, since()[-1500:])
    # OTHER is eligible for a GET of its own; the retiring worker sends none.
    sent = [line for line in since().splitlines() if "autocert: request " in line]
    assert not sent, sent
    assert "scheduler pump stops" in since(), since()[-1500:]
    drain_ca(ca)
    assert len(ca.ari_gets) == 1 and len(ca.pq_names) == 2, (ca.ari_gets, ca.pq_names)
    for bad in ARI_TEARDOWN_BAD:
        assert bad not in after, (bad, [x for x in after.splitlines() if bad in x])
    assert since().count("exited with code 0") == 1, since()[-1500:]
    assert not ca.failures, ca.failures
    print("PASS ari-quit-inflight: graceful quit finished the held GET", flush=True)


# Debug line at the start of each scheduler sweep (ngx_autocert_sched_handler).
ARI_SWEEP_START = "autocert: scheduler sweep starting"
# The first sweep must have started this long before the leaf's local renewal
# time: its first name is judged within the same pump, in milliseconds.
ARI_SWEEP_MARGIN = 3


def ari_sweep_start_time(log, start):
    """Upper bound (epoch seconds) of the first sweep-start debug line written
    after `start`, or None while there is none. nginx stamps each line with
    local time at one-second resolution, so the line was written within
    [stamp, stamp + 1): take stamp + 1 so truncation never lets a late sweep
    pass. This is the worker's own clock, not the moment the harness polled."""
    for line in log.read_text()[start:].splitlines():
        if ARI_SWEEP_START not in line:
            continue
        stamp = time.strptime(line[:19], "%Y/%m/%d %H:%M:%S")
        return time.mktime(stamp) + 1
    return None


def ari_restart_in_time(ca, proc, log, start):
    """The replacement's first sweep must start before the leaf's local
    renewal time: a due snapshot is renewed with no renewalInfo GET, which is
    a different scenario. The worker needs its kick timer, account bootstrap
    and the initial sweep delay first, so a launch before the local time is
    not enough: wait for the sweep (the debug line after `start` in the log)
    and judge the time the worker logged for it. A late sweep is a harness
    timing error."""
    if ca.renew_not_after is None:
        return  # a two-day leaf: its local window is a day away
    wait_for(
        lambda: ari_sweep_start_time(log, start) is not None,
        proc,
        ca,
        log,
        "the restarted worker did not start its first sweep",
        timeout=30,
    )
    ready = ari_sweep_start_time(log, start)
    # The earliest local time: notAfter - 300 (L = 600s), or notAfter - 400
    # less up to W/10 of jitter for the 1200s late-window leaf.
    earliest = ca.renew_not_after - (
        441 if ca.scenario == "ari-late-window-min" else 300
    )
    assert ready < earliest - ARI_SWEEP_MARGIN, (
        "harness timing error: the replacement's first sweep started "
        f"{ready - earliest + ARI_SWEEP_MARGIN:.1f}s past its deadline "
        f"({ARI_SWEEP_MARGIN}s before the leaf's local renewal time; slow runner)"
    )


def check_ari_chain(path, ca, nginx_args, proc, cleanup):
    """PQC-11c: a name that falls due while a later name's GET is open is
    ordered before the scan starts yet another optional GET."""
    log = path / "error.log"

    def text():
        return log.read_text()

    # NAME's short leaf is issued last, so no other order runs inside its
    # ARI_LEAD seconds: order OTHER and THIRD first, then add NAME.
    wait_for(
        lambda: text().count(PQ_VALIDATED) == 2,
        proc,
        ca,
        log,
        "first PQ orders not validated",
        timeout=60,
    )
    assert ca.pq_names == [OTHER, THIRD], ca.pq_names
    stop_nginx_checked(proc, ca)
    config = path / "nginx.conf"
    conf = config.read_text()
    names = f"server_name {OTHER} {THIRD};"
    assert conf.count(names) == 1, conf
    config.write_text(conf.replace(names, f"server_name {NAME} {OTHER} {THIRD};"))
    proc = subprocess.Popen(nginx_args, stdout=subprocess.DEVNULL)
    cleanup.callback(stop_nginx, proc)
    wait_for(
        lambda: text().count(PQ_VALIDATED) == 3,
        proc,
        ca,
        log,
        "short-lived PQ order not validated",
        timeout=60,
    )
    assert ca.pq_names == [OTHER, THIRD, NAME], ca.pq_names
    # Scan order: NAME, OTHER, THIRD.
    leaves = [ca.pq_leaves[2], *ca.pq_leaves[:2]]
    ids = ["/renewal-info/" + ari_cert_id(leaf) for leaf in leaves]
    assert len(ids) == 3 and len(set(ids)) == 3, ids
    stop_nginx_checked(proc, ca)
    ca.ari_open = True
    start = len(text())
    proc = subprocess.Popen(nginx_args, stdout=subprocess.DEVNULL)
    cleanup.callback(stop_nginx, proc)
    ari_restart_in_time(ca, proc, log, start)
    local_due = ca.renew_not_after - 300

    # NAME: GET (not due). OTHER: GET held past NAME's local time. Then the
    # scan holds a freed slot, a fresh fetch-eligible THIRD and a due NAME.
    wait_for(
        lambda: len(ca.renew_arrivals) >= 4,
        proc,
        ca,
        log,
        "due name was not renewed",
        timeout=max(local_due - int(time.time()), 0) + 40,
    )
    wait_for(
        lambda: len(ca.ari_gets) >= 3,
        proc,
        ca,
        log,
        "third renewalInfo GET",
        timeout=40,
    )
    assert [get for get, _ in ca.ari_gets] == ids, (ca.ari_gets, ids)
    assert ca.ari_hold_end is not None and ca.ari_hold_end >= local_due, (
        ca.ari_hold_end,
        local_due,
    )
    assert ca.pq_names[3] == NAME, ca.pq_names
    renewed, third_get = ca.renew_arrivals[3][0], ca.ari_gets[2][1]
    assert renewed <= third_get, (
        "a later optional GET started before the due renewal",
        renewed,
        third_get,
    )
    wait_for(
        lambda: text().count(PQ_VALIDATED) == 4,
        proc,
        ca,
        log,
        "due renewal not validated",
    )
    time.sleep(3)
    assert len(ca.ari_gets) == 3 and len(ca.pq_names) == 4, (ca.ari_gets, ca.pq_names)
    assert not ca.failures, ca.failures
    print(
        "PASS ari-chain-due-first: due name ordered before the next GET",
        flush=True,
    )


def check_ari_fresh_ahead(path, ca, nginx_args, proc, cleanup):
    """PQC-11c: a due name AHEAD of the cursor is ordered before the scan
    starts an optional GET for a fresh name in front of it, and the names
    the order jumped over still get their GET afterwards."""
    log = path / "error.log"

    def text():
        return log.read_text()

    wait_for(
        lambda: text().count(PQ_VALIDATED) == 3,
        proc,
        ca,
        log,
        "first PQ orders not validated",
        timeout=60,
    )
    assert ca.pq_names == [OTHER, THIRD, NAME], ca.pq_names
    ids = ["/renewal-info/" + ari_cert_id(leaf) for leaf in ca.pq_leaves]
    assert len(ids) == 3 and len(set(ids)) == 3, ids
    stop_nginx_checked(proc, ca)
    ca.ari_open = True
    start = len(text())
    proc = subprocess.Popen(nginx_args, stdout=subprocess.DEVNULL)
    cleanup.callback(stop_nginx, proc)
    ari_restart_in_time(ca, proc, log, start)
    local_due = ca.renew_not_after - 300

    # OTHER: GET held past NAME's local time (NAME is the last, short-leaf
    # name). The scan then holds a freed slot, a fresh fetch-eligible THIRD
    # and, after it, a due NAME.
    wait_for(
        lambda: len(ca.renew_arrivals) >= 4,
        proc,
        ca,
        log,
        "due name was not renewed",
        timeout=max(local_due - int(time.time()), 0) + 40,
    )
    assert ca.ari_hold_end is not None and ca.ari_hold_end >= local_due, (
        ca.ari_hold_end,
        local_due,
    )
    assert ca.pq_names[3] == NAME, ca.pq_names
    renewed = ca.renew_arrivals[3][0]
    before = [get for get, when in ca.ari_gets if when <= renewed]
    assert before == [ids[0]], (
        "an optional GET started before the due renewal",
        before,
        ca.ari_gets,
    )
    wait_for(
        lambda: text().count(PQ_VALIDATED) == 4,
        proc,
        ca,
        log,
        "due renewal not validated",
    )
    # The name the order jumped over still gets its GET in this sweep.
    wait_for(
        lambda: len(ca.ari_gets) >= 2,
        proc,
        ca,
        log,
        "second renewalInfo GET",
        timeout=40,
    )
    assert [get for get, _ in ca.ari_gets] == ids[:2], (ca.ari_gets, ids)
    assert ca.ari_gets[1][1] >= renewed, (ca.ari_gets, renewed)
    time.sleep(3)
    assert len(ca.ari_gets) == 2 and len(ca.pq_names) == 4, (ca.ari_gets, ca.pq_names)
    assert not ca.failures, ca.failures
    print(
        "PASS ari-fresh-ahead-due: due name ahead of the cursor ordered "
        "before the next GET",
        flush=True,
    )


def check_ari_tail(path, ca, nginx_args, proc, cleanup):
    """PQC-11c: a name that falls due while the last renewalInfo GET is open
    is ordered when that GET ends, not at the next floor wake."""
    log = path / "error.log"

    def text():
        return log.read_text()

    wait_for(
        lambda: text().count(PQ_VALIDATED) == 2,
        proc,
        ca,
        log,
        "first PQ orders not validated",
        timeout=60,
    )
    assert ca.pq_names == [NAME, OTHER], ca.pq_names
    ids = ["/renewal-info/" + ari_cert_id(leaf) for leaf in ca.pq_leaves]
    assert len(ids) == 2 and len(set(ids)) == 2, ids
    stop_nginx_checked(proc, ca)
    ca.ari_open = True
    start = len(text())
    proc = subprocess.Popen(nginx_args, stdout=subprocess.DEVNULL)
    cleanup.callback(stop_nginx, proc)
    ari_restart_in_time(ca, proc, log, start)
    local_due = ca.renew_not_after - 300

    wait_for(
        lambda: len(ca.pq_times) >= 3,
        proc,
        ca,
        log,
        "due name was not renewed",
        timeout=max(local_due - int(time.time()), 0) + 40,
    )
    assert [get for get, _ in ca.ari_gets] == ids, (ca.ari_gets, ids)
    assert ca.ari_hold_end is not None and ca.ari_hold_end >= local_due, (
        ca.ari_hold_end,
        local_due,
    )
    assert ca.pq_names[2] == NAME, ca.pq_names
    # The test build's sweep floor is 5s: a wake that waits for it cannot
    # order sooner than that after the GET.
    late = ca.pq_times[2] - ca.ari_hold_t
    assert late < 4, f"due name ordered {late:.1f}s after the last GET ended"
    wait_for(
        lambda: text().count(PQ_VALIDATED) == 3,
        proc,
        ca,
        log,
        "due renewal not validated",
    )
    assert not ca.failures, ca.failures
    print(f"PASS ari-tail-due: ordered {late:.2f}s after the last GET", flush=True)


def check_ari_classical(path, ca, nginx_args, proc, cleanup):
    """PQC-11c: a classical certificate that falls due while a renewalInfo
    GET is open is ordered as soon as the GET ends, before the scan starts
    the next optional GET. The rescan is time based:
    it reads every classical certificate, so a GET that ends before
    the earliest noted renewal time must not repeat it."""
    log = path / "error.log"

    def text():
        return log.read_text()

    cleanup.callback(ca.ari_release.set)
    cleanup.callback(ca.ari_step[1].set)
    wait_for(
        lambda: text().count(PQ_VALIDATED) == 2,
        proc,
        ca,
        log,
        "first PQ orders not validated",
        timeout=60,
    )
    assert ca.pq_names == [OTHER, THIRD], ca.pq_names
    assert [name for name, _ in ca.classic_orders] == [OTHER, THIRD], ca.classic_orders
    ids = ["/renewal-info/" + ari_cert_id(leaf) for leaf in ca.pq_leaves]
    assert len(ids) == 2 and len(set(ids)) == 2, ids
    classic = path / "store" / THIRD / "fullchain.pem"
    assert classic.is_file(), "no classical certificate to make due"
    before = classic.read_bytes()
    stop_nginx_checked(proc, ca)
    # Only THIRD (a two-day leaf; OTHER's lives three) falls due, ARI_LEAD
    # seconds after the restart: renew_before is its remaining lifetime then.
    dates, _ = openssl(
        "x509", "-in", classic, "-noout", "-enddate", "-dateopt", "iso_8601"
    )
    not_after = datetime.datetime.fromisoformat(
        dates.decode().strip().split("=", 1)[1].replace("Z", "+00:00")
    ).timestamp()
    due_at = int(time.time()) + ARI_LEAD
    config = path / "nginx.conf"
    conf = config.read_text()
    assert conf.count("autocert_renew_before 1h;") == 1, conf
    config.write_text(
        conf.replace(
            "autocert_renew_before 1h;",
            f"autocert_renew_before {int(not_after) - due_at}s;",
        )
    )
    ca.ari_open = True
    start = len(text())
    proc = subprocess.Popen(nginx_args, stdout=subprocess.DEVNULL)
    cleanup.callback(stop_nginx, proc)
    wait_for(
        lambda: ari_sweep_start_time(log, start) is not None,
        proc,
        ca,
        log,
        "the restarted worker did not start its first sweep",
        timeout=30,
    )
    assert ari_sweep_start_time(log, start) < due_at - ARI_SWEEP_MARGIN, (
        "harness timing error: the first sweep started after THIRD fell due"
    )

    # OTHER's GET is open, and the classical scan of this sweep is
    # over. THIRD's classical certificate falls due while it is held, so it
    # is due when the GET ends; a fresh fetch-eligible THIRD follows OTHER.
    wait_for(lambda: ca.ari_gets, proc, ca, log, "no renewalInfo GET", timeout=40)
    assert [get for get, _ in ca.ari_gets] == [ids[0]], (ca.ari_gets, ids)
    assert len(ca.classic_orders) == 2, ca.classic_orders
    time.sleep(max(0.0, due_at + 1.5 - time.time()))
    released = time.time()
    ca.ari_release.set()
    wait_for(
        lambda: len(ca.classic_orders) >= 3,
        proc,
        ca,
        log,
        "the due classical certificate was not ordered after the GET",
        timeout=20,
    )
    assert ca.classic_orders[2][0] == THIRD, ca.classic_orders
    ordered = ca.classic_orders[2][1]
    assert ordered >= released, (ordered, released)
    # The GET for THIRD follows the classical order, never precedes it.
    wait_for(
        lambda: len(ca.ari_gets) >= 2,
        proc,
        ca,
        log,
        "second renewalInfo GET",
        timeout=40,
    )
    assert [get for get, _ in ca.ari_gets] == ids, (ca.ari_gets, ids)
    assert ordered <= ca.ari_gets[1][1], (
        "an optional GET started before the due classical order",
        ordered,
        ca.ari_gets,
    )
    wait_for(
        lambda: classic.read_bytes() != before,
        proc,
        ca,
        log,
        "classical order not stored",
    )
    # THIRD's GET is still held, so no sweep scans and the counts cannot move.
    assert len(ca.classic_orders) == 3 and len(ca.pq_names) == 2, (
        ca.classic_orders,
        ca.pq_names,
    )
    # OTHER's classical certificate is read by the sweep's own scan and by the
    # one rescan after its GET, whose deadline had passed. THIRD's GET ends
    # inside the retry noted for the order the rescan launched, so it reads
    # nothing again (a rescan after every GET reads it a third time).
    seen = f'cert for "{OTHER}" fresh until'
    reads = text()[start:].count(seen)
    assert reads == 2, ("classical rescans", reads)
    # What THIRD's GET end does is logged before the sweep completes; a later
    # sweep, which reads again, is not counted.
    ended = len(text())
    ca.ari_step[1].set()
    done = "scheduler sweep completed"
    wait_for(
        lambda: done in text()[ended:],
        proc,
        ca,
        log,
        "the sweep did not complete after the second GET",
        timeout=20,
    )
    after = text()[ended:].split(done, 1)[0].count(seen)
    assert after == 0, ("classical rescan after the second GET", after)
    assert len(ca.classic_orders) == 3 and len(ca.pq_names) == 2, (
        ca.classic_orders,
        ca.pq_names,
    )
    assert not ca.failures, ca.failures
    print(
        "PASS ari-classical-due: classical order ahead of the next GET, "
        "one rescan per deadline",
        flush=True,
    )


def assert_ari_held_open(proc, ca, log, *held):
    """Each (CA, held request) pair is still connected, not just unanswered."""
    probe = time.time()
    wait_for(
        lambda: all(
            key in server.ari_closed_req or server.ari_alive.get(key, 0) > probe
            for server, key in held
        ),
        proc,
        ca,
        log,
        "a held request was not polled",
        timeout=5,
    )
    closed = [key for server, key in held if key in server.ari_closed_req]
    assert not closed, ("held connections closed early", closed)


def check_ari_overlap(path, ca, dead, nginx_args, proc, cleanup):
    """The account retry of a dead CA and a renewalInfo GET of another CA run
    side by side: neither waits for the other, and a quit ends both cleanly."""
    log = path / "error.log"
    for event in (*ca.ari_step, dead.ari_release):
        cleanup.callback(event.set)
    wait_for(
        lambda: log.read_text().count(PQ_VALIDATED) == 3,
        proc,
        ca,
        log,
        "first PQ orders not validated",
        timeout=60,
    )
    ids = ["/renewal-info/" + ari_cert_id(leaf) for leaf in ca.pq_leaves]
    stop_nginx_checked(proc, ca)
    ca.ari_open = True
    before = len(dead.dir_gets)
    # One directory GET fails at the start; the next one is the retry.
    dead.dir_hold_at = before + 2
    master = start_ari_master(path, nginx_args, cleanup)
    wait_for(lambda: ca.ari_gets, master, ca, log, "no renewalInfo GET", timeout=40)
    assert len(dead.dir_gets) == before + 1, dead.dir_gets
    failed = dead.dir_gets[before]
    # The first GET alone cannot stay open until the retry, so end it late.
    time.sleep(max(0.0, failed + 20 - time.time()))
    assert_ari_held_open(master, ca, log, (ca, 1))
    assert not ca.ari_done, "harness timing error: the first GET ended"
    ca.ari_step[0].set()
    wait_for(lambda: len(ca.ari_gets) >= 2, master, ca, log, "second GET")
    wait_for(
        lambda: len(dead.dir_gets) >= before + 2,
        master,
        ca,
        log,
        "the account retry waited for the renewalInfo GET",
        timeout=max(failed + 36 - time.time(), 0),
    )
    assert_ari_held_open(master, ca, log, (ca, 2), (dead, 0))
    assert len(ca.ari_done) == 1, "harness timing error: the second GET ended"
    ca.ari_step[1].set()
    wait_for(
        lambda: len(ca.ari_gets) >= 3,
        master,
        ca,
        log,
        "the renewalInfo GET waited for the account retry",
    )
    assert_ari_held_open(master, ca, log, (ca, 3), (dead, 0))
    assert len(dead.dir_done) == before + 1, "harness timing error: the retry ended"
    assert [get for get, _ in ca.ari_gets] == ids, (ca.ari_gets, ids)
    mark = len(log.read_bytes())

    def since():
        return log.read_bytes()[mark:].decode("utf-8", "replace")

    assert_ari_held_open(master, ca, log, (ca, 3), (dead, 0))
    master.send_signal(signal.SIGQUIT)
    wait_for(
        lambda: "gracefully shutting down" in since(),
        master,
        ca,
        log,
        "worker was not draining",
    )
    assert len(ca.ari_done) == 2 and len(dead.dir_done) == before + 1, (
        "harness timing error: a held request ended before the quit",
        ca.ari_done,
        dead.dir_done,
    )
    assert master.poll() is None, "master left with requests open"
    ca.ari_step[2].set()
    dead.ari_release.set()
    try:
        code = master.wait(timeout=40)
    except subprocess.TimeoutExpired:
        raise AssertionError("master did not quit: " + since()[-1500:]) from None
    after = log.read_text()
    assert code == 0, (code, since()[-1500:])
    for bad in ARI_TEARDOWN_BAD:
        assert bad not in after, (bad, [x for x in after.splitlines() if bad in x])
    assert since().count("exited with code 0") == 1, since()[-1500:]
    drain_ca(ca)
    drain_ca(dead)
    assert len(ca.ari_gets) == 3 and len(ca.pq_names) == 3, (ca.ari_gets, ca.pq_names)
    assert not ca.failures and not dead.failures, (ca.failures, dead.failures)
    print(
        "PASS ari-bootstrap-overlap: account retry and renewalInfo GET ran together",
        flush=True,
    )


def check_ari_successor(path, ca, proc, log):
    """PQC-11c: a hint is dropped when the stored leaf was replaced by another
    one with the same validity."""
    wait_for(lambda: ARI_ACCEPTED in log.read_text(), proc, ca, log, "no hint")
    snapshot = pq_snapshot(path)
    data = snapshot.read_bytes()
    _, _, payload = data.partition(b"\n\n")
    chain = payload[: int(pq_renew_header(data)["chain_bytes"])]
    end = b"-----END CERTIFICATE-----\n"
    old, issuers = chain.split(end, 1)
    old += end
    (path / "old-leaf.pem").write_bytes(old)
    # The same key, names, AKI and dates; only the serial differs.
    new, _ = openssl(
        "x509",
        "-in",
        path / "old-leaf.pem",
        "-CA",
        ca.cert,
        "-CAkey",
        ca.key,
        "-set_serial",
        "4660",
        "-preserve_dates",
    )
    assert ari_cert_id(new) != ari_cert_id(old)
    dates = [openssl("x509", "-noout", "-dates", data=leaf)[0] for leaf in (old, new)]
    assert dates[0] == dates[1], dates
    opens = ca.ari_window[0]
    assert time.time() < opens - 2, "harness timing error: replaced the leaf late"
    staged = snapshot.with_name("successor.tmp")
    staged.write_bytes(pq_snapshot_rebuild(data, chain=new + issuers))
    staged.chmod(0o600)
    os.replace(staged, snapshot)
    wait_for(
        lambda: "was for another certificate; dropped" in log.read_text(),
        proc,
        ca,
        log,
        "the hint was not dropped",
        timeout=max(opens - int(time.time()), 0) + 20,
    )
    # No order on the dropped hint, and the new leaf's GET waits RETRY_MIN.
    time.sleep(6)
    assert "within the CA renewal window" not in log.read_text()
    assert len(ca.pq_names) == 1 and len(ca.ari_gets) == 1, (ca.pq_names, ca.ari_gets)
    assert not ca.failures, ca.failures
    print("PASS ari-same-validity: hint for the replaced leaf dropped", flush=True)


def check_ari_recheck_error(path, ca, proc, log):
    """PQC-11c: a transient failure of the CertID recheck is unknown: no order,
    the hint is kept, and the retry after the unknown interval renews on it."""
    wait_for(lambda: ARI_ACCEPTED in log.read_text(), proc, ca, log, "no hint")
    opens, closes = ca.ari_window
    failed = "test renewalInfo recheck failed"
    wait_for(
        lambda: failed in log.read_text(),
        proc,
        ca,
        log,
        "the recheck was not reached",
        timeout=max(closes - int(time.time()), 0) + 15,
    )
    wait_for(
        lambda: log.read_text().count(PQ_VALIDATED) == 2,
        proc,
        ca,
        log,
        "no hinted renewal after the failed recheck",
        timeout=PQC_UNKNOWN_RETRY + 30,
    )
    second = ca.renew_arrivals[1][0]
    # The failed recheck ran inside the window; the order waits out the retry
    # (1s for nginx's cached clock) and no longer.
    earliest = opens + PQC_UNKNOWN_RETRY - 1
    latest = closes + PQC_UNKNOWN_RETRY + 10
    assert earliest <= second <= latest, (opens, second, closes)
    text = log.read_text()
    assert text.count(failed) == 1, text.count(failed)
    assert "within the CA renewal window" in text, text[-1500:]
    assert "; dropped" not in text, "the hint was dropped"
    assert len(ca.pq_names) == 2 and len(ca.ari_gets) == 1, (ca.pq_names, ca.ari_gets)
    assert not ca.failures, ca.failures
    print("PASS ari-recheck-error: retried, then renewed on the hint", flush=True)


def check_ari(path, ca, nginx_args, proc, cleanup):
    """PQC-11c: the RFC 9773 renewal hint moves PQ renewal earlier, never later."""
    if ca.scenario == "ari-teardown-inflight":
        check_ari_teardown(path, ca, nginx_args, proc, cleanup)
        return
    if ca.scenario == "ari-quit-inflight":
        check_ari_quit(path, ca, nginx_args, proc, cleanup)
        return
    if ca.scenario == "ari-chain-due-first":
        check_ari_chain(path, ca, nginx_args, proc, cleanup)
        return
    if ca.scenario == "ari-fresh-ahead-due":
        check_ari_fresh_ahead(path, ca, nginx_args, proc, cleanup)
        return
    if ca.scenario == "ari-tail-due":
        check_ari_tail(path, ca, nginx_args, proc, cleanup)
        return
    if ca.scenario == "ari-classical-due":
        check_ari_classical(path, ca, nginx_args, proc, cleanup)
        return
    scenario = ca.scenario
    log = path / "error.log"

    def text():
        return log.read_text()

    def validated():
        return text().count(PQ_VALIDATED)

    # A second name: ari-429-hold shows the 429 hold covers the whole CA,
    # ari-serial-order that a held GET keeps other work of the CA waiting.
    n = 2 if scenario in {"ari-429-hold", "ari-serial-order"} else 1
    wait_for(lambda: validated() == n, proc, ca, log, "first PQ orders not validated")
    assert ca.pq_names[0] == NAME, ca.pq_names
    leaf = ca.pq_leaves[0]
    want = None
    if scenario != "ari-no-aki-no-get":
        want = "/renewal-info/" + ari_cert_id(leaf)
    else:
        dump, _ = openssl("x509", "-noout", "-text", data=leaf)
        assert b"Authority Key Identifier" not in dump, "leaf has an AKI"
    # The order's own sweep never revisits its name; a restarted worker binds
    # the stored snapshot first, which is when the hint is fetched.
    stop_nginx_checked(proc, ca)
    ca.ari_open = True
    start = len(text())
    if scenario == "ari-recheck-error":
        # nginx drops the inherited environment; only `env` survives.
        conf = path / "nginx.conf"
        config = conf.read_text()
        conf.write_text(
            "env AUTOCERT_TEST_ARI_RECHECK_FAIL=1;\n" + config, encoding="ascii"
        )
    proc = subprocess.Popen(nginx_args, stdout=subprocess.DEVNULL)
    cleanup.callback(stop_nginx, proc)
    ari_restart_in_time(ca, proc, log, start)

    if scenario == "ari-serial-order":
        # NAME falls due, and OTHER waits for its GET, while NAME's is held.
        cleanup.callback(ca.ari_release.set)
        wait_for(
            lambda: ca.ari_hold_t is not None,
            proc,
            ca,
            log,
            "no renewalInfo GET held",
            timeout=40,
        )
        time.sleep(max(0.0, ca.ari_hold_t + 6 - time.time()))
        ca.ari_release.set()

    if scenario in ARI_NO_GET:
        wait_for(
            lambda: PQ_NOT_DUE.search(text()[start:]),
            proc,
            ca,
            log,
            "PQ snapshot was not judged",
        )
        time.sleep(3)
        assert not ca.ari_gets, ("renewalInfo fetched", ca.ari_gets)
        assert ARI_ACCEPTED not in text() and ARI_USABLE not in text()
        if scenario == "ari-no-aki-no-get":
            assert "has no RFC 9773 CertID" in text(), text()[-1500:]
        assert len(ca.pq_names) == 1, ca.pq_names
        print(f"PASS {scenario}: no renewalInfo GET", flush=True)
        return

    wait_for(lambda: ca.ari_done, proc, ca, log, "no renewalInfo GET", timeout=40)
    assert ca.ari_gets[0][0] == want, (ca.ari_gets, want)
    if scenario != "ari-serial-order":
        assert len(ca.ari_gets) == 1, ca.ari_gets

    if scenario == "ari-same-validity":
        check_ari_successor(path, ca, proc, log)
        return

    if scenario == "ari-recheck-error":
        check_ari_recheck_error(path, ca, proc, log)
        return

    if scenario in ARI_BAD_WINDOW:
        wait_for(lambda: ARI_USABLE in text(), proc, ca, log, "hint not discarded")
        line = next(item for item in text().splitlines() if ARI_USABLE in item)
        assert f"(status 200, {ARI_BAD_WINDOW[scenario]})" in line, line
        assert ARI_ACCEPTED not in text(), "bad window accepted"
        found = PQ_NOT_DUE.findall(text()[start:])
        assert found, "no PQ not-due decision after the restart"
        local_due = int(found[0])
        # A (wrongly) accepted hint would renew 2-4s after the GET: look
        # past that but stop before the local window.
        time.sleep(max(0, min(8, local_due - 2 - time.time())))
        # Waking late is not a failure: the order arrival is checked against
        # the local window below. Check for an early order only while still
        # inside the window.
        if time.time() < local_due - 1:
            assert ca.pq_names == [NAME], ("bad window renewed early", ca.pq_names)
        assert len(ca.ari_gets) == 1, ca.ari_gets
        assert not ca.failures, ca.failures

    if scenario in {"ari-valid-renews-early", "ari-retry-min"}:
        wait_for(
            lambda: validated() == 2,
            proc,
            ca,
            log,
            "hinted PQ renewal did not happen",
            timeout=30,
        )
        assert ARI_ACCEPTED in text(), text()[-1500:]
        _, second = (when for when, _ in ca.renew_arrivals)
        # Not before the served window opens (1s for nginx's cached clock),
        # and soon after it closes.
        opens, closes = ca.ari_window
        assert opens - 1 <= second <= closes + 10, (opens, second, closes)
        # The two-day lifetime puts the local window about a day ahead.
        fields = pq_renew_header(pq_snapshot(path).read_bytes())
        assert pq_renew_epoch(fields["not_after"]) - second > PQ_RENEW_DAY, fields
        # The successor snapshot waits RETRY_MIN: one hint GET, no renew loop.
        # Its rebind (logged before the order's validated notice) sets the
        # next fetch to RETRY_MIN after the renewal, not just past this wait.
        nexts = ARI_NEXT.findall(text()[start:])
        assert nexts, "no renewalInfo deferral logged for the successor"
        after = int(nexts[-1])
        assert second - 1 + ARI_RETRY_MIN <= after <= second + ARI_RETRY_MIN + 30, (
            after,
            second,
        )
        time.sleep(9)
        if scenario == "ari-retry-min":
            # The failing second name keeps sweeping; each sweep re-judges the
            # renewed first name. Its hold doubles per failure (test base 5s:
            # 5 << min(fails - 1, 6), at most 320s), so wait for two further
            # attempts within two maximal holds instead of a fixed window.
            before = len(ca.pq_other)
            wait_for(
                lambda: len(ca.pq_other) - before >= 2,
                proc,
                ca,
                log,
                "no further sweeps after the hinted renewal",
                timeout=2 * 320 + 10,
            )
        assert len(ca.pq_names) == 2 and len(ca.ari_gets) == 1, (
            ca.pq_names,
            ca.ari_gets,
        )
        assert not ca.failures, ca.failures
        print(f"PASS {scenario}: renewed on the hint, once", flush=True)
        return

    # Short leaf: the local renewal is 15s away; every outcome renews there.
    # The renewal time T is the one the worker logged, not a wall-clock guess.
    found = PQ_NOT_DUE.findall(text()[start:])
    assert found, "no PQ not-due decision after the restart"
    due = int(found[0])
    na = ca.renew_not_after
    if scenario in ARI_BAD_WINDOW:
        assert ARI_ACCEPTED not in text(), "bad window accepted"
    if scenario == "ari-late-window-min":
        # W = 400s plus up to W/10 of jitter; a hint cannot pick before 300s.
        assert na - 441 <= due <= na - 399, (due, na)
    else:
        # L = 600s: W = 200s is under the 300s margin, so T = notAfter - 300.
        assert na - 301 <= due <= na - 300, (due, na)
    wait_for(
        lambda: validated() == n + 1,
        proc,
        ca,
        log,
        "PQ renewal did not happen at the local window",
        timeout=max(due - int(time.time()), 0) + 40,
    )
    arrived = ca.renew_arrivals[n][0]
    # A hint is at least 80s later (control c), so this still catches it.
    assert due - 1 <= arrived <= due + 20, (arrived, due)
    expected = {
        "ari-404-local": "(status 404, unexpected status)",
        "ari-429-hold": "(status 429, unexpected status)",
        "ari-5xx-local": "(status 503, unexpected status)",
    }
    if scenario in expected:
        assert expected[scenario] in text(), text()[-1500:]
        assert ARI_ACCEPTED not in text()
    elif scenario not in ARI_BAD_WINDOW:
        # A valid window later than the local one is not honoured.
        assert ARI_ACCEPTED in text(), text()[-1500:]
    if scenario == "ari-serial-order":
        assert ca.ari_done[0] <= arrived, "order overlapped the renewalInfo GET"
        assert ca.ari_hold_t == due, (ca.ari_hold_t, due)
        assert ca.ari_hold_end is not None and ca.ari_hold_end >= due, (
            ca.ari_hold_end,
            due,
        )
        # Client side: while the GET was held (past T) the worker started no
        # other ACME request. The GET request line itself is the last one.
        held = ca.ari_hold_log[start:]
        get_at = held.index("/renewal-info/")
        assert "autocert: request " not in held[get_at:], held[get_at:][-1500:]
        # OTHER's GET follows, after the order that fell due meanwhile.
        wait_for(
            lambda: len(ca.ari_gets) >= 2,
            proc,
            ca,
            log,
            "second renewalInfo GET",
            timeout=40,
        )
        other = "/renewal-info/" + ari_cert_id(ca.pq_leaves[1])
        assert ca.ari_gets[1][0] == other, (ca.ari_gets, other)
        assert ca.ari_gets[1][1] >= arrived, (ca.ari_gets, arrived)
    time.sleep(4)
    gets = 2 if scenario == "ari-serial-order" else 1
    assert len(ca.pq_names) == n + 1 and len(ca.ari_gets) == gets, (
        ca.pq_names,
        ca.ari_gets,
    )
    assert ca.pq_names[n] == NAME, ca.pq_names
    assert sorted(ca.created) == sorted([CLASSIC] * n + [PQ] * (n + 1)), ca.created
    if scenario == "ari-429-hold":
        # The second name was judged and eligible for a GET of its own, so
        # only the CA-wide hold kept it from being sent.
        fresh = f'ML-DSA-65 name "{OTHER}" renewalInfo not before 0\n'
        assert fresh in text()[start:], "second name was not eligible"
    assert not ca.failures, ca.failures
    if scenario in ARI_BAD_WINDOW:
        print(
            f"PASS {scenario}: discarded ({ARI_BAD_WINDOW[scenario]}), "
            "renewed at the local window (notAfter - "
            f"{ca.renew_not_after - arrived:.0f}s)",
            flush=True,
        )
        return
    print(
        f"PASS {scenario}: renewed at the local window "
        f"(notAfter - {ca.renew_not_after - arrived:.0f}s)",
        flush=True,
    )


def check_pq_variant_store(ca, proc, start, verify_publication, chain, anchor, prior):
    standalone = pq_snapshot(ca.path)
    first, second = (alternate_snapshot(ca.path, n) for n in (1, 2))
    stage = first.with_suffix(".tmp")
    mtc = ca.mtc is not None
    first_trust = (
        ("mtc", sha256((ca.path / "mtc-ca.pem").read_bytes()), "verified")
        if mtc
        else ("x509", anchor, "absent")
    )
    initial_first = check_pq_snapshot(ca, first, 1, *first_trust, alternate=1)
    initial_second = check_pq_snapshot(ca, second, 1, "x509", anchor, alternate=2)
    assert ca.orders[1]["standalone_at_poll"] == prior
    assert ca.alt_polls[1][1] - ca.alt_polls[1][0] >= 1.9
    assert {file.name for file in standalone.parent.iterdir()} == {
        standalone.name,
        first.name,
        second.name,
    }

    # A private directory cannot be used as the alternate's staging file.
    # The other alternate is still independently replaceable after rollout.
    stage.mkdir(mode=0o700)
    stop_nginx_checked(proc, ca)
    pq_store_due(standalone)
    successor, successor_log, successor_sock = start("successor")
    replacement = verify_publication(successor, successor_log, 2)
    assert replacement == ca.orders[2]["standalone_at_poll"] and replacement != prior
    assert sha256(first.read_bytes()) == initial_first and stage.is_dir()
    assert f'refusing reserved PQ file "{stage.name}"' in successor_log.read_text()
    new_second = check_pq_snapshot(ca, second, 2, "x509", anchor, alternate=2)
    assert new_second != initial_second
    assert ca.orders[2]["alternates"][2][0] != ca.orders[1]["alternates"][2][0]
    classical_tls(successor_sock, ca, chain)
    stop_nginx_checked(successor, ca)
    pq_store_due(standalone)

    stage.rmdir()
    first.write_bytes(
        b"autocert-pq 1\nvariant=standalone\ncertificate_url_sha256=invalid\n"
        b"chain_bytes=999999\n\n"
    )
    repaired, repaired_log, repaired_sock = start("repaired")
    repaired_standalone = verify_publication(repaired, repaired_log, 3)
    assert repaired_standalone == ca.orders[3]["standalone_at_poll"]
    assert repaired_standalone != replacement
    assert check_pq_snapshot(ca, first, 3, *first_trust, alternate=1) != initial_first
    assert ca.orders[3]["alternates"][1][0] != ca.orders[1]["alternates"][1][0]
    assert sha256(second.read_bytes()) == new_second
    assert "answered 404; quarantined" in repaired_log.read_text()
    assert {file.name for file in standalone.parent.iterdir()} == {
        standalone.name,
        first.name,
        second.name,
    }
    classical_tls(repaired_sock, ca, chain)
    assert ca.created == ca.finalized == ca.downloads == [CLASSIC, PQ, PQ, PQ]
    assert not ca.failures, ca.failures
    print(f"PASS {ca.scenario}: isolated alternate snapshots, rollout and repair")
    stop_nginx_checked(repaired, ca)
    check_pq_handover(ca, start, verify_publication, chain, first_trust)


def check_pq_handover(ca, start, verify_publication, chain, first_trust):
    """PQC-11b: a renewal never leaves a variant without its last good file.

    Order 4 publishes a new standalone, then alternate-1 answers 202 and
    arrives late, and alternate-2 is issued by the wrong CA. While
    alternate-1 waits, a fresh worker loads both previous alternates; after
    the order, alternate-1 is the successor and alternate-2 keeps its
    previous bytes and stays loaded.
    """
    standalone = pq_snapshot(ca.path)
    first, second = (alternate_snapshot(ca.path, n) for n in (1, 2))
    old_first, old_second = (sha256(f.read_bytes()) for f in (first, second))
    # Keep alternate-1 at 202 until the old alternates are checked below.
    ca.alt1_hold.set()
    pq_store_due(standalone)
    late, late_log, late_sock = start("late")
    wait_for(
        lambda: "alt1_at_wait" in ca.orders.get(4, {}),
        late,
        ca,
        late_log,
        "renewal did not reach the late alternate-1",
    )
    assert ca.orders[4]["alt1_at_wait"] == old_first
    metrics = pq_metrics(ca.path)
    check_pq_order_metrics(metrics, success=0, failure=0, completed=False)
    assert (
        metrics[f'autocert_pq_certificate_status{{name="{NAME}",status="valid"}}'] == 1
    )
    expiry = f'autocert_pq_certificate_expiry_timestamp_seconds{{name="{NAME}"}}'
    assert metrics[expiry] > time.time(), metrics[expiry]

    # The standalone is published, but keep the order parked at the alternate
    # until both the fresh and stale snapshot scrapes have completed.
    fresh = standalone.read_bytes()
    expired = int(time.time()) - 10
    try:
        pq_store_due(standalone, expires=expired)
        stale = pq_metrics(ca.path)
        check_pq_order_metrics(stale, success=0, failure=0, completed=False)
        valid = f'autocert_pq_certificate_status{{name="{NAME}",status="valid"}}'
        assert stale[valid] == 1 and stale[expiry] == expired, (
            stale[valid],
            stale[expiry],
        )
    finally:
        standalone.write_bytes(fresh)

    loaded = 'loaded PQ alternate-{} snapshot for "' + NAME + '"'
    classical_tls(late_sock, ca, chain)
    wait_for(
        lambda: all(loaded.format(n) in late_log.read_text() for n in (1, 2)),
        late,
        ca,
        late_log,
        "previous alternates were not loaded during the hand-over",
    )
    notes = late_log.read_text()
    assert "ML-DSA-65 alternate 1 candidate ready" not in notes, (
        "alternate-1 was replaced before the previous one was checked"
    )
    assert sha256(first.read_bytes()) == old_first
    ca.alt1_hold.clear()
    verify_publication(late, late_log, 4)
    wait_for(
        lambda: (
            f'PQ alternates for "{NAME}" settled, 1 of 2 valid' in late_log.read_text()
        ),
        late,
        ca,
        late_log,
        "late alternate-1 did not settle",
    )
    notes = late_log.read_text()
    assert f'PQ alternate 2 for "{NAME}" is not usable; quarantined' in notes
    check_pq_order_metrics(pq_metrics(ca.path), success=1, failure=0, completed=True)
    assert ca.orders[4]["alt2_at_poll"] == old_second
    assert sha256(second.read_bytes()) == old_second
    assert check_pq_snapshot(ca, first, 4, *first_trust, alternate=1) != old_first
    # cert_cb refreshes a name at most once per second.
    for _ in range(5):
        time.sleep(1.1)
        classical_tls(late_sock, ca, chain)
        notes = late_log.read_text()
        if notes.count(loaded.format(1)) == 2:
            break
    assert notes.count(loaded.format(1)) == 2, "late alternate-1 was not loaded"
    assert loaded.format(2) in notes
    for gone in ("dropped PQ alternate-2", "purged expired PQ alternate-2"):
        assert gone not in notes, gone
    assert {file.name for file in standalone.parent.iterdir()} == {
        standalone.name,
        first.name,
        second.name,
    }
    assert ca.created == ca.finalized == ca.downloads == [CLASSIC, *[PQ] * 4]
    assert not ca.failures, ca.failures
    print(f"PASS {ca.scenario}: late, wrong-issuer and kept alternates hand over")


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


def check_pq_alt_crash(path, ca, nginx_args, proc, cleanup, anchor):
    """PQC-11b: a crashed alternate link is recovered by the next publish.

    The no-replace fallback crashes after linking alternate-1, leaving the
    live name and its staging name on one inode (st_nlink 2), which a worker
    refuses to load. The next order returns no alternate-1: its standalone
    publish must still recover that pair, so the complete earlier alternate
    becomes loadable with unchanged bytes.
    """
    snapshot = pq_snapshot(path)
    alternate = alternate_snapshot(path, 1)
    stage = alternate.with_suffix(".tmp")
    log = path / "error.log"
    assert proc.wait(timeout=30) == 75, "alternate linked-name crash not reached"
    assert snapshot.stat().st_nlink == 1
    assert alternate.stat().st_ino == stage.stat().st_ino
    assert alternate.stat().st_nlink == stage.stat().st_nlink == 2
    crashed = check_pq_snapshot(ca, alternate, 1, "x509", anchor, alternate=1)
    (path / "nginx.sock").unlink()
    pq_store_due(snapshot)
    start = len(log.read_text())
    recovered = subprocess.Popen(nginx_args, stdout=subprocess.DEVNULL)
    cleanup.callback(stop_nginx, recovered)
    wait_for(
        lambda: PQ_VALIDATED in log.read_text()[start:],
        recovered,
        ca,
        log,
        "renewal after the alternate crash did not complete",
    )
    check_pq_snapshot(ca, snapshot, 2, "x509", anchor)
    assert not stage.exists() and alternate.stat().st_nlink == 1, (
        "next publish did not recover the crashed alternate pair"
    )
    assert check_pq_snapshot(ca, alternate, 1, "x509", anchor, alternate=1) == crashed
    assert 2 not in ca.orders or "alternates" not in ca.orders[2]
    loaded = f'loaded PQ alternate-1 snapshot for "{NAME}"'
    classic = path / "store" / NAME / "fullchain.pem"
    classical_tls(path / "nginx.sock", ca, classic.read_bytes())
    wait_for(
        lambda: loaded in log.read_text()[start:],
        recovered,
        ca,
        log,
        "recovered alternate was not loaded",
    )
    assert ca.created == ca.finalized == ca.downloads == [CLASSIC, PQ, PQ]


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
        stop_nginx_checked(proc, ca)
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
    elif scenario == ALT_CRASH:
        check_pq_alt_crash(path, ca, nginx_args, proc, cleanup, anchor)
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


def check_pq_backoff(ca, log):
    """No retry of the failed PQ order came before its backoff deadline."""
    retries = sorted(ca.pq_retries)
    failed = re.findall(
        r"^(\S+ \S+) [^\n]*ML-DSA-65 order failed", log.read_text(), re.M
    )
    assert len(failed) >= len(retries), ("PQ retry without a recorded failure", retries)
    # One name fails here, so retry N follows failure N.
    for count, (stamp, retry) in enumerate(zip(failed, retries, strict=False)):
        # NGX_AUTOCERT_TEST backoff: 5s doubled per failure up to 6 times,
        # less ngx_time() truncation.
        delay = 5 << min(count, 6)
        due = time.mktime(time.strptime(stamp, "%Y/%m/%d %H:%M:%S")) + delay - 1
        assert retry >= due, ("PQ retry ignored the backoff", count + 1, retries)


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
        if scenario == "pq-truncated":
            metrics = pq_metrics(ca.path)
            check_pq_order_metrics(metrics, success=0, failure=1, completed=True)
            assert (
                metrics[
                    f'autocert_pq_certificate_status{{name="{NAME}",status="unusable"}}'
                ]
                == 1
            )
            assert (
                f'autocert_pq_certificate_expiry_timestamp_seconds{{name="{NAME}"}}'
                not in metrics
            )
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
            "pq-mtc-landmark-expired",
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
    check_pq_backoff(ca, log)
    verdict = (
        ("verified" if verify else "accepted with warning") if accepted else "rejected"
    )
    print(f"PASS {scenario}: {verdict}")


def check_mtc_landmark_lapse(log, proc, ca):
    """A landmark that expires after publication withdraws nothing."""
    snapshot = pq_snapshot(ca.path)
    stored = sha256(snapshot.read_bytes())
    time.sleep(max(0, ca.landmark_expiry + 1 - time.time()))
    start = len(log.read_text())
    wait_for(
        lambda: (
            "scheduler sweep completed" in log.read_text()[start:]
            and PQ_NOT_DUE.search(log.read_text()[start:])
        ),
        proc,
        ca,
        log,
        "no sweep judged the stored PQ snapshot after the landmark expired",
        timeout=20,
    )
    assert ca.created == ca.finalized == [CLASSIC, PQ], (ca.created, ca.finalized)
    assert sha256(snapshot.read_bytes()) == stored, "stored certificate changed"
    assert not ca.failures, ca.failures
    print("PASS pq-mtc-landmark-expiring: the stored certificate stays")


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
    if scenario == "pq-alt-unavailable-long":
        # Either alternate may be polled first; the other is never asked.
        assert sum(polls.values()) == 1, polls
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


def check_refused_nonce_dropped(ca):
    """The refused nonce is never signed again (RFC 8555 s6.5).

    After the failed newNonce GET, the next POST is preceded by another GET
    and carries the nonce that GET returned.
    """
    order = ["authz", "challenge", "authz", "finalize", "order", "cert"]
    expected = [
        ("GET", "/nonce"),
        ("POST", "/account"),
        ("POST", "/new-order"),
        *(("POST", f"/{step}/0") for step in order),
        ("POST", "/new-order"),  # PQ order, refused with no usable nonce
        ("GET", "/nonce"),  # fails
        ("GET", "/nonce"),
        ("POST", "/new-order"),
        *(("POST", f"/{step}/1") for step in order),
    ]
    assert [entry[:2] for entry in ca.wire] == expected, ca.wire
    refused = expected.index(("GET", "/nonce"), 1) - 1
    assert ca.wire[refused][2] == ca.lost_nonce, ca.wire
    assert ca.wire[refused + 1][2] is None, ca.wire
    assert ca.wire[refused + 3][2] == ca.wire[refused + 2][2], ca.wire
    assert [entry[2] for entry in ca.wire].count(ca.lost_nonce) == 1, ca.wire


# PQC-17b: an existing account.key drives the account. Every JWS is verified
# with the pinned OpenSSL CLI against the key the jwk names.
EAB_DIRECTORY = {
    "mldsa-eab": True,
    "p384-eab-created": True,
    "p384-eab-existing": True,
    "p384-eab-missing": True,
    "p384-eab-false": False,
    "p384-eab-string": "true",
    "recovery-old-quiet": True,
}
EAB_NOTICE = "requires External Account Binding (EAB) to register an account"
EAB_LOOKUP_CASES = {"p384-eab-created", "p384-eab-existing", "p384-eab-missing"}
MLDSA = {
    "mldsa-fixture-selftest": None,
    "mldsa-order": "ML-DSA-65",
    "mldsa-bad-nonce": "ML-DSA-65",
    "mldsa-bad-nonce-missing": "ML-DSA-65",
    "mldsa-bad-nonce-invalid": "ML-DSA-65",
    "mldsa-bad-nonce-twice": "ML-DSA-65",
    "mldsa-eab": "ML-DSA-65",
    "mldsa-bad-alg": "ML-DSA-65",
    "mldsa-44": "ML-DSA-44",
    "p384-account": "ES384",
    "p384-eab-created": "ES384",
    "p384-eab-existing": "ES384",
    "p384-eab-missing": "ES384",
    "p384-eab-false": "ES384",
    "p384-eab-string": "ES384",
    "p256-account": "ES256",
}
RECOVERY = (
    "recovery-old",
    "recovery-old-quiet",
    "recovery-next",
    "recovery-next-only",
    "recovery-unknown",
    "recovery-readable",
    "recovery-symlink",
    "recovery-transient",
    "recovery-peer-closed",
    "recovery-empty-response",
    "recovery-nonobject-response",
    "recovery-malformed-response",
    "recovery-status-same-length-name",
    "recovery-status-nonstring",
    "recovery-status-duplicate",
    "recovery-status-wrong-value",
    "recovery-no-location",
    "recovery-location-same-length-name",
    "recovery-location-duplicate",
    "recovery-location-other-origin",
    "recovery-location-unsafe",
    "recovery-no-nonce",
    "recovery-empty-nonce",
    "recovery-invalid-nonce",
    "recovery-short-nonce",
    "recovery-valid-nonce-symbols",
    "recovery-bad-nonce-no-nonce",
    "recovery-bad-nonce-empty",
    "recovery-bad-nonce-invalid",
    "recovery-deactivated",
    "recovery-bad-alg",
    "recovery-current-bad-alg",
    "recovery-bad-alg-ec",
    "recovery-next-rejected",
    "recovery-bad-nonce",
    "recovery-bad-nonce-twice",
    "recovery-switch-after-bad-nonce",
    "recovery-switch-after-bad-nonce-twice",
    "recovery-switch-nonce-error",
    "recovery-retry-nonce-error",
    "recovery-register-nonce-error",
    "recovery-register-nonce-refused",
    "recovery-switch-nonce-http-error",
    "recovery-retry-nonce-http-error",
    "recovery-register-nonce-http-error",
    "recovery-accounts-dir-mode",
    "recovery-per-ca-dir-mode",
    "recovery-empty-key",
    "recovery-key-open-error",
    "recovery-key-create-error",
    "recovery-key-recheck-error",
    "recovery-recheck-nonregular",
    "recovery-recheck-inode",
    "recovery-recheck-mode",
    "recovery-recheck-owner",
    "recovery-pending-recheck-error",
    "recovery-pending-stat-error",
    "recovery-migration-stat-error",
    "recovery-migration-stat-error-filtered",
    "recovery-pending-inplace",
    "recovery-pending-inplace-discard",
    "recovery-current-inplace",
    "recovery-current-inplace-promote",
    "recovery-current-private-mismatch",
    "recovery-pending-private-mismatch",
    "recovery-pending-corrupt",
    "recovery-pending-reopen-error",
    "recovery-pending-swap",
    "recovery-pending-fifo",
    "recovery-rename-error",
    "recovery-discard-error",
    "recovery-register-contact",
    "recovery-rename-crash",
    "recovery-sync-interrupted",
    "recovery-sync-error",
    "recovery-key-open-error-filtered",
    "recovery-symlink-filtered",
    "recovery-next-only-filtered",
    "recovery-key-recheck-error-filtered",
    "recovery-rename-error-filtered",
    "recovery-sync-error-filtered",
    "recovery-unknown-filtered",
)
RECOVERY_NONCE_ERRORS = {
    "recovery-switch-nonce-error",
    "recovery-retry-nonce-error",
    "recovery-register-nonce-refused",
}
REGISTER_NONCE_FAILS = {
    "recovery-register-nonce-error",
    "recovery-register-nonce-refused",
}
RECOVERY_NONCE_HTTP_ERRORS = {
    "recovery-switch-nonce-http-error",
    "recovery-retry-nonce-http-error",
    "recovery-register-nonce-http-error",
}
ACCOUNT_NOT_FOUND = {"type": "urn:ietf:params:acme:error:accountDoesNotExist"}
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
BAD_PUBLIC_KEY = {
    "type": "urn:ietf:params:acme:error:badPublicKey",
    "detail": "account key not accepted",
}
KEY_CHANGE_MALFORMED = {
    "type": "urn:ietf:params:acme:error:malformed",
    "detail": "keyChange request not accepted",
}
RATE_LIMITED = {
    "type": "urn:ietf:params:acme:error:rateLimited",
    "detail": "too many keyChange requests",
}
# Same length as the badPublicKey type, so only the bytes differ.
UNAUTHORIZED = {
    "type": "urn:ietf:params:acme:error:unauthorized",
    "detail": "keyChange not authorized",
}
# Shorter than ":badNonce", with another four-letter member.
SHORT_TYPE = {"type": "denied", "note": "fixture problem"}
# Problem replies to the first keyChange, and to the replay after a 503.
KEY_CHANGE_REJECTIONS = {
    "roll-bad-public-key": (400, BAD_PUBLIC_KEY),
    "roll-malformed": (400, KEY_CHANGE_MALFORMED),
    "roll-rate-limited": (429, RATE_LIMITED),
    "roll-unauthorized": (403, UNAUTHORIZED),
}
KEY_CHANGE_REPLAY_REJECTIONS = {
    "roll-replay-bad-public-key": (400, BAD_PUBLIC_KEY),
    "roll-replay-malformed": (400, KEY_CHANGE_MALFORMED),
}
# First keyChange replies that do not prove the CA refused the change.
KEY_CHANGE_UNCERTAIN_PROBLEMS = {
    "roll-problem-timeout": (408, KEY_CHANGE_MALFORMED),
    "roll-problem-no-body": (400, b""),
    "roll-problem-not-json": (400, b"{"),
    "roll-problem-not-object": (400, b"[]"),
    "roll-problem-duplicate-type": (
        400,
        (
            b'{"type":"urn:ietf:params:acme:error:malformed",'
            b'"type":"urn:ietf:params:acme:error:malformed"}'
        ),
    ),
    "roll-problem-type-number": (400, {"type": 1}),
    "roll-problem-empty-type": (400, {"type": ""}),
    # A rejection in all but its media type, application/json.
    "roll-problem-json-media-type": (403, KEY_CHANGE_MALFORMED),
    # Not an ACME type.
    "roll-short-type": (400, SHORT_TYPE),
}
# Applied keyChanges answered with a problem that does not prove a refusal:
# a badNonce the POST layer must not retry, with a status other than 400 (RFC
# 8555 s6.5) or with duplicate type members; the generic problem of a proxy
# (RFC 9457 s4.2.1); an internal error of the CA after the change.
DUPLICATE_TYPE_BAD_NONCE = (
    b'{"type":"urn:ietf:params:acme:error:badNonce",'
    b'"type":"urn:ietf:params:acme:error:malformed"}'
)
KEY_CHANGE_APPLIED_UNCERTAIN = {
    "roll-bad-nonce-408": (408, BAD_NONCE),
    "roll-bad-nonce-500": (500, BAD_NONCE),
    "roll-bad-nonce-duplicate-type": (400, DUPLICATE_TYPE_BAD_NONCE),
    "roll-proxy-problem": (403, {"type": "about:blank", "title": "Forbidden"}),
    "roll-server-internal": (
        400,
        {"type": "urn:ietf:params:acme:error:serverInternal"},
    ),
}
KEY_CHANGE_REJECTION_LOGS = {
    "roll-bad-public-key": (
        "keyChange badPublicKey, the CA refused the ML-DSA-65 account key"
    ),
    "roll-replay-bad-public-key": "keyChange badPublicKey, the CA refused",
    "roll-malformed": (
        'keyChange rejected, status 400, problem type "'
        'urn:ietf:params:acme:error:malformed"'
    ),
    "roll-replay-malformed": (
        'keyChange rejected, status 400, problem type "'
        'urn:ietf:params:acme:error:malformed"'
    ),
    "roll-rate-limited": (
        'keyChange rejected, status 429, problem type "'
        'urn:ietf:params:acme:error:rateLimited"'
    ),
    "roll-unauthorized": (
        'keyChange rejected, status 403, problem type "'
        'urn:ietf:params:acme:error:unauthorized"'
    ),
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


def plant_account_key(path, ca, alg, name="account.key"):
    """Write a key where the module looks for this CA's account."""
    digest = hashlib.sha256(f"{ca.base}/directory".encode()).hexdigest()[:16]
    directory = path / "store" / "accounts" / digest
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    (path / "store" / "accounts").chmod(0o700)
    key = directory / name
    if alg in EC_JOSE:
        args = ("-algorithm", "EC", "-pkeyopt", f"ec_paramgen_curve:{EC_JOSE[alg][0]}")
    else:
        args = ("-algorithm", alg)
    pem, _ = openssl("genpkey", *args)
    descriptor = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(pem)
    return key


def mismatched_ec_private(pem):
    """Change only the EC private scalar inside a PKCS#8 key."""
    label = b"PRIVATE KEY"
    header = b"-----BEGIN " + label + b"-----"
    footer = b"-----END " + label + b"-----"
    match = re.fullmatch(
        re.escape(header) + rb"\s+([A-Za-z0-9+/=\s]+)" + re.escape(footer) + rb"\s*",
        pem,
    )
    assert match, "expected an unencrypted PKCS#8 key"
    outer = der_items(base64.b64decode(match.group(1)))
    assert len(outer) == 1 and outer[0][0] == 0x30
    fields = der_items(outer[0][2])
    assert [item[0] for item in fields[:3]] == [0x02, 0x30, 0x04]
    ec = der_items(fields[2][2])
    assert len(ec) == 1 and ec[0][0] == 0x30
    ec_fields = der_items(ec[0][2])
    assert [item[0] for item in ec_fields[:2]] == [0x02, 0x04]
    scalar = bytearray(ec_fields[1][2])
    assert len(scalar) == 48, "expected a P-384 scalar"
    scalar[-1] ^= 1
    ec_fields[1] = (0x04, der_tlv(0x04, bytes(scalar)), bytes(scalar))
    fields[2] = (0x04, der_tlv(0x04, der_seq(*(item[1] for item in ec_fields))), b"")
    der = der_seq(*(item[1] for item in fields))
    body = base64.encodebytes(der).rstrip(b"\n")
    return header + b"\n" + body + b"\n" + footer + b"\n"


def unix_http_get(sock, uri, name):
    import http.client

    class UnixHTTP(http.client.HTTPConnection):
        def connect(self):
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(5)
            self.sock.connect(str(sock))

    connection = UnixHTTP(name, timeout=5)
    try:
        connection.request("GET", uri)
        response = connection.getresponse()
        body = response.read()
    finally:
        connection.close()
    assert response.status == 200, (response.status, body[:200])
    return body.decode("ascii")


def fetch_key_authorization(path, token, name):
    return unix_http_get(
        path / "http.sock", f"/.well-known/acme-challenge/{token}", name
    )


def pq_metrics(path):
    body = unix_http_get(path / "metrics.sock", "/metrics", NAME)
    return {
        label: int(value)
        for label, value in (
            line.rsplit(" ", 1)
            for line in body.splitlines()
            if not line.startswith("#")
        )
    }


def tls_variants(path):
    prefix = 'autocert_tls_certificate_variants_total{variant="'
    observed = {
        label[len(prefix) : -2]: value
        for label, value in pq_metrics(path).items()
        if label.startswith(prefix)
    }
    assert set(observed) == {
        "unknown",
        "none",
        "classical",
        "standalone",
        "alternate-1",
        "alternate-2",
    }, observed
    return observed


def check_pq_order_metrics(metrics, *, success, failure, completed):
    for result, want in (("success", success), ("failure", failure), ("declined", 0)):
        label = f'autocert_pq_orders_total{{name="{NAME}",result="{result}"}}'
        assert metrics[label] == want, f"{label}: got {metrics[label]}, want {want}"
    stamp = f'autocert_pq_last_order_timestamp_seconds{{name="{NAME}"}}'
    assert (stamp in metrics) == completed, stamp


class MldsaHandler(Handler):
    def signed(self):
        if self.verified is not None:
            return self.verified
        ca = self.server
        assert self.headers["Content-Type"] == "application/jose+json"
        length = int(self.headers["Content-Length"])
        assert 0 < length < ca.jws_limit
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
        else:
            assert set(meta) == {"kid", "alg", "nonce", "url"}
            assert meta["kid"] == ca.base + ca.account_path
            assert ca.account is not None and alg == ca.account[0], alg
            account = ca.account
        if ca.expect_alg is not None:
            assert alg == ca.expect_alg, (alg, ca.expect_alg)
        signing_input = f"{env['protected']}.{env['payload']}".encode()
        signature = canonical_b64(env["signature"])
        verify_jws(alg, account[2], signing_input, signature, ca.path)
        if self.path == "/account":
            self.account_key = account
            self.record_account_key(account)
        ca.verified.append(alg)
        self.verified = canonical_b64(env["payload"]), meta["nonce"]
        return self.verified

    def record_account_key(self, account):
        ca = self.server
        assert ca.account in (None, account), "account key changed"
        ca.account = account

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

    def reject_nonce(self):
        ca = self.server
        ca.fresh.clear()
        unusable = ERROR_NONCE_UNUSABLE.get(ca.scenario)
        self.reply(400, BAD_NONCE, fresh=unusable is None, **(unusable or {}))

    def do_POST(self):
        ca = self.server
        self.verified = None
        payload, nonce = self.signed()
        if self.path == "/account":
            ca.account_posts.append((payload, nonce))
            data = json.loads(payload)
            if ca.scenario in EAB_LOOKUP_CASES:
                assert data == {"onlyReturnExisting": True}, data
                if ca.scenario == "p384-eab-created":
                    self.reply(201, {"status": "valid"}, location="/account-id")
                elif self.account_key[2] == ca.existing_account_spki:
                    if len(ca.account_posts) == 1:
                        self.reject_nonce()
                        return
                    check_nonce_retry(
                        ca.account_posts[0], ca.account_posts[-1], ca.fresh
                    )
                    self.reply(200, {"status": "valid"}, location="/account-id")
                else:
                    self.reply(400, ACCOUNT_NOT_FOUND)
                return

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
            if ca.scenario == "mldsa-bad-nonce-twice":
                self.reject_nonce()
                return
            if ca.scenario in MLDSA_NONCE_RETRY:
                if len(ca.account_posts) == 1:
                    self.reject_nonce()
                    return
                check_nonce_retry(ca.account_posts[0], ca.account_posts[-1], ca.fresh)
            self.reply(201, {}, location="/account-id")
            return
        if self.path == "/new-order" and ca.scenario in MLDSA_NONCE_RETRY:
            ca.order_posts.append((payload, nonce))
            if len(ca.order_posts) == 1:
                self.reject_nonce()
                return
            check_nonce_retry(ca.order_posts[0], ca.order_posts[-1], ca.fresh)
        if self.path.startswith("/challenge/"):
            token = f"token-{self.path.split('/')[-1]}"
            served = fetch_key_authorization(ca.path, token, ca.names[0])
            expected = f"{token}.{jwk_thumbprint(ca.account[1])}"
            assert served == expected, (served, expected)
            ca.key_authorizations.append(served)
        super().do_POST()


MLDSA_NONCE_RETRY = {"mldsa-bad-nonce", *ERROR_NONCE_UNUSABLE}


class MldsaCA(CA):
    def __init__(self, path, scenario, cert, key, names):
        super().__init__(path, scenario, cert, key, names)
        self.RequestHandlerClass = MldsaHandler
        self.expect_alg = MLDSA.get(scenario)
        self.account = None
        self.account_posts = []
        self.first_account_error = None
        self.order_posts = []
        self.key_authorizations = []
        self.verified = []
        self.eab_key = os.urandom(32)
        self.eab_checked = 0
        self.account_path = "/account-id"
        self.existing_account_spki = None
        self.jws_limit = 65536


class RecoveryHandler(MldsaHandler):
    def do_GET(self):
        if self.path == "/nonce":
            ca = self.server
            ca.requests.append(("GET", "nonce"))
            if ca.scenario in RECOVERY_NONCE_HTTP_ERRORS and ca.account_posts:
                ca.nonce_errors += 1
                self.reply(503, {})
            elif ca.scenario == "recovery-register-nonce-error" and ca.account_posts:
                # The GET connects and then dies, so the failure reaches the
                # module's completion handler instead of the request start.
                ca.nonce_errors += 1
                self.close_connection = True
            else:
                ca.nonce_gets.append(self.reply(204, b"", fresh=True))
            return
        super().do_GET()

    def record_account_key(self, account):
        # A probe never enrolls the key it presents.
        assert account[2] in self.server.keys, (
            "unexpected key reached recovery endpoint"
        )

    def do_POST(self):
        if self.path != "/account":
            if self.path == "/new-order" and self.server.scenario == (
                "recovery-sync-interrupted"
            ):
                messages = (self.server.path / "error.log").read_text().splitlines()
                assert messages.count("fixture interrupted directory fsync") == 1, (
                    "order started before the directory fsync interruption"
                )
                assert messages.count("fixture completed directory fsync retry") == 1, (
                    "order started before a successful directory fsync retry"
                )
            super().do_POST()
            return

        ca = self.server
        self.verified = None
        payload, nonce = self.signed()
        data = json.loads(payload)
        key = self.account_key[2]
        ca.account_posts.append((ca.keys[key], payload, nonce))
        ca.requests.append(("POST", ca.keys[key]))
        if (
            (ca.scenario == "recovery-current-inplace" and ca.keys[key] == "old")
            or (
                ca.scenario == "recovery-current-inplace-promote"
                and ca.keys[key] == "next"
            )
            or (
                ca.scenario == "recovery-current-private-mismatch"
                and ca.keys[key] == "old"
            )
        ):
            ca.current_key.write_bytes(ca.changed_current)
        if ca.scenario == "recovery-pending-inplace-discard" and ca.keys[key] == "old":
            ca.pending.write_bytes(ca.changed_pending)
        if ca.keys[key] == "next":
            if ca.scenario in {
                "recovery-pending-corrupt",
                "recovery-pending-private-mismatch",
            }:
                ca.pending.write_bytes(ca.changed_pending)
            elif ca.scenario in {
                "recovery-pending-reopen-error",
                "recovery-pending-swap",
                "recovery-pending-fifo",
            }:
                (ca.path / "fail-pending-recheck").touch()

        if ca.pending.is_symlink() or ca.pending.exists():
            assert data == {"onlyReturnExisting": True}, (
                "plain newAccount sent while account.key.next exists"
            )
            assert data["onlyReturnExisting"] is True
        else:
            assert ca.scenario in {
                "recovery-rename-crash",
                "recovery-register-nonce-error",
                "recovery-register-nonce-refused",
                "recovery-register-nonce-http-error",
                "recovery-register-contact",
            }
            expected = {"termsOfServiceAgreed": True}
            if ca.scenario == "recovery-register-contact":
                expected["contact"] = ["mailto:fixture@example.test"]
            assert data == expected, "newAccount did not send the configured payload"
            assert data["termsOfServiceAgreed"] is True
            assert key == ca.active_key, "restart used a different account key"

        if ca.scenario in RECOVERY_NONCE_ERRORS:
            (ca.path / "fail-next-ca-connect").touch()
        if ca.scenario in {
            "recovery-pending-recheck-error",
            "recovery-recheck-nonregular",
            "recovery-recheck-inode",
            "recovery-recheck-mode",
            "recovery-recheck-owner",
        }:
            (ca.path / "fail-pending-recheck").touch()

        if (
            ca.scenario
            in {
                "recovery-retry-nonce-error",
                "recovery-register-nonce-error",
                "recovery-register-nonce-refused",
                "recovery-register-nonce-http-error",
                "recovery-bad-nonce-empty",
                "recovery-bad-nonce-invalid",
            }
            or (
                ca.scenario == "recovery-retry-nonce-http-error"
                and len(ca.account_posts) == 1
            )
            or (
                ca.scenario in {"recovery-bad-nonce", "recovery-bad-nonce-twice"}
                and (
                    len(ca.account_posts) == 1
                    or ca.scenario == "recovery-bad-nonce-twice"
                )
            )
            or (
                ca.scenario
                in {
                    "recovery-switch-after-bad-nonce",
                    "recovery-switch-after-bad-nonce-twice",
                }
                and (
                    (ca.keys[key] == "old" and len(ca.account_posts) == 1)
                    or (ca.keys[key] == "next" and len(ca.account_posts) == 3)
                    or (
                        ca.scenario == "recovery-switch-after-bad-nonce-twice"
                        and ca.keys[key] == "next"
                    )
                )
            )
        ):
            # Without a nonce in the error, newAccount needs the newNonce
            # GET that the register-nonce scenarios fail.
            response_nonce = self.reply(
                400,
                {"type": "urn:ietf:params:acme:error:badNonce"},
                nonce_header=ca.scenario
                not in {
                    "recovery-bad-nonce-no-nonce",
                    "recovery-register-nonce-error",
                    "recovery-register-nonce-refused",
                    "recovery-register-nonce-http-error",
                },
                nonce_value=(
                    ""
                    if ca.scenario == "recovery-bad-nonce-empty"
                    else "bad+"
                    if ca.scenario == "recovery-bad-nonce-invalid"
                    else None
                ),
            )
            if len(ca.account_posts) == 1:
                ca.bad_nonce_response = response_nonce
            elif ca.keys[key] == "next" and len(ca.account_posts) == 3:
                ca.pending_bad_nonce_response = response_nonce
        elif (
            ca.scenario == "recovery-transient"
            or ca.scenario == "recovery-retry-nonce-http-error"
        ):
            self.reply(503, {"type": "urn:ietf:params:acme:error:serverInternal"})
        elif ca.scenario == "recovery-peer-closed":
            self.close_connection = True
        elif ca.scenario == "recovery-empty-response":
            self.reply(200, b"", location="/account-id")
        elif ca.scenario == "recovery-nonobject-response":
            self.reply(200, [], location="/account-id")
        elif ca.scenario == "recovery-malformed-response":
            self.reply(200, b"{", location="/account-id")
        elif ca.scenario == "recovery-status-same-length-name":
            ca.account = self.account_key
            self.reply(
                200,
                {"x": 1, "statux": "invalid", "status": "valid"},
                location="/account-id",
            )
        elif ca.scenario == "recovery-status-nonstring":
            self.reply(200, {"status": 1}, location="/account-id")
        elif ca.scenario == "recovery-status-duplicate":
            self.reply(
                200, b'{"status":"valid","status":"valid"}', location="/account-id"
            )
        elif ca.scenario == "recovery-status-wrong-value":
            self.reply(200, {"status": "vapid"}, location="/account-id")
        elif ca.scenario == "recovery-location-same-length-name":
            self.reply(
                200,
                {"status": "valid"},
                headers=(("Locatiox", ca.base + "/account-id"),),
            )
        elif ca.scenario == "recovery-location-duplicate":
            self.reply(
                200,
                {"status": "valid"},
                location="/account-id",
                headers=(("Location", ca.base + "/account-id"),),
            )
        elif ca.scenario == "recovery-location-other-origin":
            self.reply(
                200,
                {"status": "valid"},
                headers=(("Location", "https://other.example.test/account-id"),),
            )
        elif ca.scenario == "recovery-location-unsafe":
            self.reply(200, {"status": "valid"}, location='/account-"id')
        elif ca.scenario == "recovery-no-nonce":
            ca.account = self.account_key
            self.reply(
                200, {"status": "valid"}, location="/account-id", nonce_header=False
            )
        elif ca.scenario == "recovery-empty-nonce":
            ca.account = self.account_key
            self.reply(200, {"status": "valid"}, location="/account-id", nonce_value="")
        elif ca.scenario == "recovery-invalid-nonce":
            ca.account = self.account_key
            self.reply(
                200, {"status": "valid"}, location="/account-id", nonce_value="bad+"
            )
        elif ca.scenario == "recovery-short-nonce":
            ca.account = self.account_key
            self.reply(
                200, {"status": "valid"}, location="/account-id", nonce_value="A"
            )
        elif ca.scenario == "recovery-valid-nonce-symbols":
            ca.account = self.account_key
            self.reply(
                200, {"status": "valid"}, location="/account-id", nonce_value="-_"
            )
        elif ca.scenario == "recovery-bad-nonce-no-nonce":
            self.reply(
                400,
                {"type": "urn:ietf:params:acme:error:badNonce"},
                nonce_header=False,
            )
        elif ca.scenario == "recovery-no-location":
            self.reply(200, {"status": "valid"})
        elif ca.scenario == "recovery-register-contact":
            ca.account = self.account_key
            self.reply(200, {"status": "valid"}, location="/account-id")
        elif ca.scenario == "recovery-pending-inplace" and ca.keys[key] == "next":
            ca.pending.write_bytes(ca.changed_pending)
            ca.account = self.account_key
            self.reply(200, {"status": "valid"}, location="/account-id")
        elif (ca.scenario == "recovery-current-bad-alg" and ca.keys[key] == "old") or (
            ca.scenario in {"recovery-bad-alg", "recovery-bad-alg-ec"}
            and ca.keys[key] == "next"
        ):
            self.reply(400, BAD_ALG)
        elif ca.scenario == "recovery-next-rejected" and ca.keys[key] == "next":
            self.reply(400, {"type": "urn:ietf:params:acme:error:unauthorized"})
        elif key != ca.active_key:
            self.reply(400, ACCOUNT_NOT_FOUND)
        else:
            ca.account = self.account_key
            status = "deactivated" if ca.scenario == "recovery-deactivated" else "valid"
            self.reply(
                200,
                {"status": status, "orders": ca.base + "/account-id/orders"},
                location="/account-id",
            )


class RecoveryCA(MldsaCA):
    def __init__(self, path, scenario, cert, key, names):
        super().__init__(path, scenario, cert, key, names)
        self.RequestHandlerClass = RecoveryHandler
        self.keys = {}
        self.active_key = None
        self.requests = []
        self.nonce_gets = []
        self.nonce_errors = 0


def recovery_fault_hook(path, account_dir, pending_inode, fault, port):
    """Inject a fault scoped to the fixture's account directory or CA socket."""
    source = path / "recovery-fault.c"
    library = path / "recovery-fault.so"
    source.write_text(
        r"""
/* Match the Linux nginx build's large-file libc declarations. */
#define _FILE_OFFSET_BITS 64
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__GLIBC__)
#define OPENAT_SYMBOL "openat64"
#define FSTATAT_SYMBOL "fstatat64"
#else
#define OPENAT_SYMBOL "openat"
#define FSTATAT_SYMBOL "fstatat"
#endif

static inline void report_fault(const char *marker, size_t length)
{
    (void) write(STDERR_FILENO, marker, length);
}

/* FAIL_STAGE selects one syscall on the pending key stage file. */
#define STAGE_FCHMOD 1
#define STAGE_WRITE 2
#define STAGE_FSYNC 3
#define STAGE_CLOSE 4
#define STAGE_UNLINKAT 5

#if defined(FAIL_KEY_OPEN) || defined(FAIL_KEY_CREATE) \
    || defined(SWAP_PENDING_OPEN) \
    || defined(FAIL_KEY_STAT) || defined(MUTATE_KEY_STAT) \
    || defined(FAIL_PUBLISH_COLLISION) \
    || defined(FAIL_DISCARD) \
    || (defined(FAIL_STAGE) && STAGE_FAULT == STAGE_UNLINKAT)
static int account_directory(int fd)
{
    struct stat st;

    return fstat(fd, &st) == 0 && st.st_ino == ACCOUNT_DIR_INODE;
}
#endif

#if defined(FAIL_KEY_OPEN) || defined(FAIL_KEY_CREATE) \
    || defined(SWAP_PENDING_OPEN)
int openat(int fd, const char *name, int flags, ...)
{
    mode_t mode = 0;
    int (*open_next)(int, const char *, int, ...);
#ifdef DEFER_KEY_OPEN
    const char *trigger = getenv("RECOVERY_STAT_TRIGGER");
    int armed = trigger != NULL && access(trigger, F_OK) == 0;
#else
    int armed = 1;
#endif

#ifdef SWAP_PENDING_OPEN
    if (armed && strcmp(name, "account.key.next") == 0
        && account_directory(fd))
    {
        const char swapped[] = "fixture swapped pending account key before reopen\n";

        if (renameat(fd, "changed.key", fd, name) != 0) {
            _exit(85);
        }
        report_fault(swapped, sizeof(swapped) - 1);
    }
#else
    const char marker[] = "fixture failed account key openat\n";
#ifndef OPEN_FAULT_NAME
#define OPEN_FAULT_NAME "account.key"
#endif
    if (armed && (flags & O_CREAT) == OPEN_FAULT_MODE
        && strcmp(name, OPEN_FAULT_NAME) == 0
        && account_directory(fd))
    {
        report_fault(marker, sizeof(marker) - 1);
        errno = EIO;
        return -1;
    }
#endif
    if ((flags & O_CREAT) != 0) {
        va_list args;

        va_start(args, flags);
        mode = va_arg(args, mode_t);
        va_end(args);
    }
    open_next = dlsym(RTLD_NEXT, OPENAT_SYMBOL);
    if (open_next == NULL) {
        _exit(85);
    }
    return open_next(fd, name, flags, mode);
}
#elif defined(FAIL_KEY_STAT) || defined(MUTATE_KEY_STAT)
int fstatat(int fd, const char *name, struct stat *st, int flags)
{
    int (*stat_next)(int, const char *, struct stat *, int);
#ifndef MUTATE_KEY_STAT
    const char marker[] = "fixture failed account key fstatat\n";
#endif

#ifdef DEFER_KEY_STAT
    const char *trigger = getenv("RECOVERY_STAT_TRIGGER");
    int armed = trigger != NULL && access(trigger, F_OK) == 0;
#else
    int armed = 1;
#endif

    if (armed && strcmp(name, STAT_FAULT_NAME) == 0 && account_directory(fd)) {
#ifdef MUTATE_KEY_STAT
        stat_next = dlsym(RTLD_NEXT, FSTATAT_SYMBOL);
        if (stat_next == NULL) {
            _exit(85);
        }
        if (stat_next(fd, name, st, flags) != 0) {
            return -1;
        }
#if STAT_MUTATION == 1
        st->st_mode = (st->st_mode & ~S_IFMT) | S_IFDIR;
#elif STAT_MUTATION == 2
        st->st_ino++;
#elif STAT_MUTATION == 3
        st->st_mode |= S_IRGRP;
#elif STAT_MUTATION == 4
        st->st_uid++;
#endif
        {
            const char marker[] = "fixture mutated account key fstatat\n";
            report_fault(marker, sizeof(marker) - 1);
        }
        return 0;
#else
        report_fault(marker, sizeof(marker) - 1);
        errno = EIO;
        return -1;
#endif
    }
    stat_next = dlsym(RTLD_NEXT, FSTATAT_SYMBOL);
    if (stat_next == NULL) {
        _exit(85);
    }
    return stat_next(fd, name, st, flags);
}
#elif defined(FAIL_NONCE_CONNECT)
int connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    int (*connect_next)(int, const struct sockaddr *, socklen_t);
    const struct sockaddr_in *ca = (const struct sockaddr_in *) addr;
    const char *trigger = getenv("RECOVERY_CONNECT_TRIGGER");
    const char marker[] = "fixture refused account nonce connect\n";

    if (len == sizeof(*ca) && addr->sa_family == AF_INET
        && ca->sin_addr.s_addr == htonl(INADDR_LOOPBACK)
        && ca->sin_port == htons(FIXTURE_CA_PORT)
        && trigger != NULL && access(trigger, F_OK) == 0)
    {
        report_fault(marker, sizeof(marker) - 1);
        errno = ECONNREFUSED;
        return -1;
    }
    connect_next = dlsym(RTLD_NEXT, "connect");
    if (connect_next == NULL) {
        _exit(85);
    }
    return connect_next(fd, addr, len);
}
#elif defined(FAIL_DISCARD)
int unlinkat(int fd, const char *name, int flags)
{
    int (*unlink_next)(int, const char *, int);
    const char marker[] = "fixture failed pending account key unlinkat\n";

    if (flags == 0 && strcmp(name, "account.key.next") == 0
        && account_directory(fd))
    {
        report_fault(marker, sizeof(marker) - 1);
        errno = EIO;
        return -1;
    }
    unlink_next = dlsym(RTLD_NEXT, "unlinkat");
    if (unlink_next == NULL) {
        _exit(85);
    }
    return unlink_next(fd, name, flags);
}
#elif defined(FAIL_PENDING_FSTAT)
int fstat(int fd, struct stat *st)
{
    char descriptor[64], path[PATH_MAX];
    const char *target = getenv("RECOVERY_STAT_TRIGGER");
    int (*stat_next)(int, struct stat *);
    ssize_t length;

    (void) snprintf(descriptor, sizeof(descriptor), "/proc/self/fd/%d", fd);
    length = readlink(descriptor, path, sizeof(path) - 1);
    if (length >= 0) {
        path[length] = '\0';
        if (target != NULL && strcmp(path, target) == 0) {
            const char marker[] = "fixture failed pending account key fstat\n";

            report_fault(marker, sizeof(marker) - 1);
            errno = EIO;
            return -1;
        }
    }
#if defined(__GLIBC__)
    stat_next = dlsym(RTLD_NEXT, "fstat64");
#else
    stat_next = dlsym(RTLD_NEXT, "fstat");
#endif
    if (stat_next == NULL) {
        _exit(85);
    }
    return stat_next(fd, st);
}
#elif defined(FAIL_PUBLISH_COLLISION)
int linkat(int oldfd, const char *oldname, int newfd, const char *newname,
           int flags)
{
    int (*link_next)(int, const char *, int, const char *, int);
    int planted;
    const char existing[] = "existing pending file";

    if (strcmp(oldname, "account.key.next.tmp") == 0
        && strcmp(newname, "account.key.next") == 0
        && account_directory(newfd))
    {
        planted = openat(newfd, newname, O_CREAT | O_EXCL | O_WRONLY, 0600);
        if (planted == -1
            || write(planted, existing, sizeof(existing) - 1)
               != sizeof(existing) - 1
            || close(planted) != 0)
        {
            _exit(85);
        }
    }
    link_next = dlsym(RTLD_NEXT, "linkat");
    if (link_next == NULL) {
        _exit(85);
    }
    return link_next(oldfd, oldname, newfd, newname, flags);
}
#elif defined(FAIL_PARENT_SYNC)
int fsync(int fd)
{
    struct stat directory;
    int (*sync_next)(int);
#ifdef PARENT_SYNC_EINTR
    static int interrupted, retried;
    int synced;
#endif

    if (fstat(fd, &directory) == 0 && directory.st_ino == PARENT_DIR_INODE) {
#ifdef PARENT_SYNC_EINTR
        if (!interrupted) {
            const char marker[] = "fixture interrupted account key parent fsync\n";

            interrupted = 1;
            report_fault(marker, sizeof(marker) - 1);
            errno = EINTR;
            return -1;
        }
        if (!retried) {
            /* Only the next fsync of this directory proves the retry. */
            const char marker[] =
                "fixture flushed account key parent after interrupt\n";

            retried = 1;
            sync_next = dlsym(RTLD_NEXT, "fsync");
            if (sync_next == NULL) {
                _exit(85);
            }
            synced = sync_next(fd);
            if (synced == 0) {
                report_fault(marker, sizeof(marker) - 1);
            }
            return synced;
        }
#else
        const char marker[] = "fixture failed account key parent fsync\n";

        report_fault(marker, sizeof(marker) - 1);
        errno = EIO;
        return -1;
#endif
    }
    sync_next = dlsym(RTLD_NEXT, "fsync");
    if (sync_next == NULL) {
        _exit(85);
    }
    return sync_next(fd);
}
#elif defined(FAIL_PENDING_SYNC)
int fsync(int fd)
{
    struct stat directory, pending;
    int (*sync_next)(int);

    if (fstat(fd, &directory) == 0 && directory.st_ino == ACCOUNT_DIR_INODE
        && fstatat(fd, "account.key.next", &pending, AT_SYMLINK_NOFOLLOW) == 0)
    {
        const char marker[] = "fixture failed pending account key directory fsync\n";

        report_fault(marker, sizeof(marker) - 1);
        errno = EIO;
        return -1;
    }
    sync_next = dlsym(RTLD_NEXT, "fsync");
    if (sync_next == NULL) {
        _exit(85);
    }
    return sync_next(fd);
}
#elif defined(FAIL_RENAME)
int renameat(int from, const char *name, int to, const char *dest)
{
    struct stat key;
    int (*rename_next)(int, const char *, int, const char *);

    if (from == to && strcmp(name, "account.key.next") == 0
        && strcmp(dest, "account.key") == 0
        && fstatat(from, name, &key, AT_SYMLINK_NOFOLLOW) == 0
        && key.st_ino == PENDING_INODE)
    {
        errno = EIO;
        return -1;
    }
    rename_next = dlsym(RTLD_NEXT, "renameat");
    if (rename_next == NULL) {
        _exit(85);
    }
    return rename_next(from, name, to, dest);
}
#elif defined(FAIL_STAGE)
static void *next_symbol(const char *name)
{
    void *symbol = dlsym(RTLD_NEXT, name);

    if (symbol == NULL) {
        _exit(85);
    }
    return symbol;
}

#if STAGE_FAULT == STAGE_UNLINKAT
int unlinkat(int fd, const char *name, int flags)
{
    int (*unlink_next)(int, const char *, int) = next_symbol("unlinkat");

    if (flags == 0 && strcmp(name, "account.key.next.tmp") == 0
        && account_directory(fd))
    {
        const char marker[] = "fixture failed pending key stage unlinkat\n";

        report_fault(marker, sizeof(marker) - 1);
        errno = EIO;
        return -1;
    }
    return unlink_next(fd, name, flags);
}
#else
/* RECOVERY_STAT_TRIGGER names the stage path; match its open descriptor. */
static int stage_fd(int fd)
{
    char descriptor[64], path[PATH_MAX];
    const char *target = getenv("RECOVERY_STAT_TRIGGER");
    ssize_t length;

    if (target == NULL) {
        return 0;
    }
    (void) snprintf(descriptor, sizeof(descriptor), "/proc/self/fd/%d", fd);
    length = readlink(descriptor, path, sizeof(path) - 1);
    if (length < 0) {
        return 0;
    }
    path[length] = '\0';
    return strcmp(path, target) == 0;
}

#if STAGE_FAULT == STAGE_FCHMOD
int fchmod(int fd, mode_t mode)
{
    int (*chmod_next)(int, mode_t) = next_symbol("fchmod");

    if (stage_fd(fd)) {
        const char marker[] = "fixture failed pending key stage fchmod\n";

        report_fault(marker, sizeof(marker) - 1);
        errno = EIO;
        return -1;
    }
    return chmod_next(fd, mode);
}
#elif STAGE_FAULT == STAGE_WRITE
ssize_t write(int fd, const void *data, size_t size)
{
    static int interrupted;
    ssize_t (*write_next)(int, const void *, size_t) = next_symbol("write");

    if (stage_fd(fd)) {
        if (!interrupted) {
            const char marker[] = "fixture interrupted pending key stage write\n";

            interrupted = 1;
            (void) write_next(STDERR_FILENO, marker, sizeof(marker) - 1);
            errno = EINTR;
            return -1;
        }
        {
            const char marker[] = "fixture failed pending key stage write\n";

            (void) write_next(STDERR_FILENO, marker, sizeof(marker) - 1);
        }
        errno = EIO;
        return -1;
    }
    return write_next(fd, data, size);
}
#elif STAGE_FAULT == STAGE_FSYNC
int fsync(int fd)
{
    int (*sync_next)(int) = next_symbol("fsync");

    if (stage_fd(fd)) {
        const char marker[] = "fixture failed pending key stage fsync\n";

        report_fault(marker, sizeof(marker) - 1);
        errno = EIO;
        return -1;
    }
    return sync_next(fd);
}
#elif STAGE_FAULT == STAGE_CLOSE
int close(int fd)
{
    int (*close_next)(int) = next_symbol("close");
    int stage = stage_fd(fd);
    int result = close_next(fd);

    /* The descriptor is released; only the reported result fails. */
    if (stage) {
        const char marker[] = "fixture failed pending key stage close\n";

        report_fault(marker, sizeof(marker) - 1);
        errno = EIO;
        return -1;
    }
    return result;
}
#else
#error "unknown STAGE_FAULT"
#endif
#endif
#else
int fsync(int fd)
{
#if SYNC_FAULT == EINTR
    static int interrupted;
    static int completed;
#endif
    struct stat directory;
    struct stat key, pending;
    int (*sync_next)(int);
    int target, result;

    target = fstat(fd, &directory) == 0
        && directory.st_ino == ACCOUNT_DIR_INODE
        && fstatat(fd, "account.key", &key, AT_SYMLINK_NOFOLLOW) == 0
        && key.st_ino == PENDING_INODE
        && fstatat(fd, "account.key.next", &pending, AT_SYMLINK_NOFOLLOW) == -1
        && errno == ENOENT;
    if (target)
    {
#if SYNC_FAULT == EINTR
        if (!interrupted) {
            const char marker[] = "fixture interrupted directory fsync\n";

            interrupted = 1;
            report_fault(marker, sizeof(marker) - 1);
            errno = EINTR;
            return -1;
        }
#elif SYNC_FAULT == EIO
        errno = EIO;
        return -1;
#else
        _exit(84);
#endif
    }
    sync_next = dlsym(RTLD_NEXT, "fsync");
    if (sync_next == NULL) {
        _exit(85);
    }
    result = sync_next(fd);
#if SYNC_FAULT == EINTR
    if (target && interrupted && !completed && result == 0) {
        const char marker[] = "fixture completed directory fsync retry\n";

        completed = 1;
        report_fault(marker, sizeof(marker) - 1);
    }
#endif
    return result;
}
#endif

""".replace("PENDING_INODE", f"UINTMAX_C({pending_inode})")
        .replace("PARENT_DIR_INODE", f"UINTMAX_C({account_dir.parent.stat().st_ino})")
        .replace("ACCOUNT_DIR_INODE", f"UINTMAX_C({account_dir.stat().st_ino})")
        .replace("FIXTURE_CA_PORT", str(port)),
        encoding="ascii",
    )
    subprocess.run(
        [
            "cc",
            "-Wall",
            "-Wextra",
            "-Werror",
            *fault,
            "-fPIC",
            "-shared",
            source,
            "-o",
            library,
            "-ldl",
        ],
        check=True,
        timeout=10,
    )
    return {
        **os.environ,
        "LD_PRELOAD": str(library),
        "RECOVERY_CONNECT_TRIGGER": str(path / "fail-next-ca-connect"),
        "RECOVERY_STAT_TRIGGER": str(path / "fail-pending-recheck"),
    }


def run_recovery_case(nginx, root, cert, tls_key, scenario):
    label = scenario
    filtered = scenario.endswith("-filtered")
    if filtered:
        scenario = scenario.removesuffix("-filtered")
    path = root / label
    path.mkdir()
    (path / "logs").mkdir()
    (path / "store").mkdir(mode=0o700)
    log = path / "error.log"
    log.touch()
    quiet = scenario == "recovery-old-quiet"
    contact = scenario == "recovery-register-contact"
    with ExitStack() as cleanup:
        ca = cleanup.enter_context(
            running_ca(path, scenario, cert, tls_key, (NAME,), factory=RecoveryCA)
        )
        key = plant_account_key(
            path,
            ca,
            "ML-DSA-65"
            if scenario == "recovery-current-bad-alg"
            else "ES256"
            if quiet
            else "ES384",
        )
        pending = plant_account_key(
            path,
            ca,
            "ES384"
            if scenario
            in {
                "recovery-bad-alg-ec",
                "recovery-current-bad-alg",
                "recovery-pending-private-mismatch",
            }
            else "ML-DSA-65",
            "account.key.next",
        )
        pending_inode = pending.stat().st_ino
        old, new = key.read_bytes(), pending.read_bytes()
        old_spki, next_spki = public_spki(key), public_spki(pending)
        ca.keys = {old_spki: "old", next_spki: "next"}
        ca.pending = pending
        ca.current_key = key
        if scenario in {
            "recovery-current-inplace",
            "recovery-current-inplace-promote",
        }:
            changed = plant_account_key(path, ca, "ES384", "changed-current.key")
            ca.changed_current = changed.read_bytes()
            changed.unlink()
        elif scenario == "recovery-current-private-mismatch":
            ca.changed_current = mismatched_ec_private(old)
            candidate = key.with_name("mismatched.key")
            candidate.write_bytes(ca.changed_current)
            assert public_spki(candidate) == old_spki
            candidate.unlink()
        if scenario in {
            "recovery-pending-inplace",
            "recovery-pending-inplace-discard",
        }:
            changed = plant_account_key(path, ca, "ML-DSA-65", "changed.key")
            ca.changed_pending = changed.read_bytes()
            changed.unlink()
        elif scenario == "recovery-pending-private-mismatch":
            ca.changed_pending = mismatched_ec_private(new)
            candidate = key.with_name("mismatched.key")
            candidate.write_bytes(ca.changed_pending)
            assert public_spki(candidate) == next_spki
            candidate.unlink()
        elif scenario == "recovery-pending-swap":
            changed = pending.with_name("changed.key")
            changed.write_bytes(new)
            changed.chmod(0o600)
            replacement_inode = changed.stat().st_ino
            assert replacement_inode != pending_inode
            assert changed.read_bytes() == new
        elif scenario == "recovery-pending-corrupt":
            ca.changed_pending = b"bad"
        elif scenario == "recovery-pending-fifo":
            os.mkfifo(pending.with_name("changed.key"), 0o600)
        faults = {
            "recovery-rename-error": ("-DFAIL_RENAME",),
            "recovery-discard-error": ("-DFAIL_DISCARD",),
            "recovery-rename-crash": ("-DSYNC_FAULT=0",),
            "recovery-sync-interrupted": ("-DSYNC_FAULT=EINTR",),
            "recovery-sync-error": ("-DSYNC_FAULT=EIO",),
            "recovery-key-open-error": ("-DFAIL_KEY_OPEN", "-DOPEN_FAULT_MODE=0"),
            "recovery-pending-reopen-error": (
                "-DFAIL_KEY_OPEN",
                "-DDEFER_KEY_OPEN",
                '-DOPEN_FAULT_NAME="account.key.next"',
                "-DOPEN_FAULT_MODE=0",
            ),
            "recovery-pending-swap": ("-DSWAP_PENDING_OPEN", "-DDEFER_KEY_OPEN"),
            "recovery-pending-fifo": ("-DSWAP_PENDING_OPEN", "-DDEFER_KEY_OPEN"),
            "recovery-key-create-error": (
                "-DFAIL_KEY_CREATE",
                '-DOPEN_FAULT_NAME="account.key.next.tmp"',
                "-DOPEN_FAULT_MODE=O_CREAT",
            ),
            "recovery-key-recheck-error": (
                "-DFAIL_KEY_STAT",
                '-DSTAT_FAULT_NAME="account.key"',
            ),
            **{
                scenario: (
                    "-DMUTATE_KEY_STAT",
                    "-DDEFER_KEY_STAT",
                    '-DSTAT_FAULT_NAME="account.key"',
                    f"-DSTAT_MUTATION={index}",
                )
                for index, scenario in enumerate(
                    (
                        "recovery-recheck-nonregular",
                        "recovery-recheck-inode",
                        "recovery-recheck-mode",
                        "recovery-recheck-owner",
                    ),
                    1,
                )
            },
            "recovery-pending-stat-error": (
                "-DFAIL_KEY_STAT",
                '-DSTAT_FAULT_NAME="account.key.next"',
            ),
            "recovery-migration-stat-error": (
                "-DFAIL_KEY_STAT",
                '-DSTAT_FAULT_NAME="account.key.next"',
            ),
            "recovery-pending-recheck-error": (
                "-DFAIL_KEY_STAT",
                "-DDEFER_KEY_STAT",
                '-DSTAT_FAULT_NAME="account.key.next"',
            ),
            **dict.fromkeys(RECOVERY_NONCE_ERRORS, ("-DFAIL_NONCE_CONNECT",)),
        }
        if scenario in {
            "recovery-next",
            "recovery-pending-private-mismatch",
            "recovery-rename-error",
            "recovery-rename-crash",
            "recovery-sync-interrupted",
            "recovery-sync-error",
            "recovery-switch-nonce-error",
            "recovery-switch-nonce-http-error",
            "recovery-pending-inplace",
            "recovery-current-inplace-promote",
            "recovery-pending-corrupt",
            "recovery-pending-reopen-error",
            "recovery-pending-swap",
            "recovery-pending-fifo",
            "recovery-switch-after-bad-nonce",
            "recovery-switch-after-bad-nonce-twice",
        }:
            ca.active_key = next_spki
        elif scenario not in {
            "recovery-unknown",
            "recovery-bad-alg",
            "recovery-bad-alg-ec",
            "recovery-next-rejected",
        }:
            ca.active_key = old_spki

        legacy = path / "store" / "account.key"
        orphaned = scenario in {
            "recovery-next-only",
            "recovery-pending-stat-error",
            "recovery-migration-stat-error",
        }
        if orphaned:
            # A flat key must not hide an orphaned per-CA pending key.
            key.rename(legacy)
            if scenario == "recovery-migration-stat-error":
                pending.unlink()
        elif scenario == "recovery-readable":
            pending.chmod(0o644)
        elif scenario == "recovery-symlink":
            target = pending.with_suffix(".source")
            pending.rename(target)
            pending.symlink_to(target.name)
        elif scenario == "recovery-accounts-dir-mode":
            key.parent.parent.chmod(0o770)
        elif scenario == "recovery-per-ca-dir-mode":
            key.parent.chmod(0o770)
        elif scenario == "recovery-empty-key":
            key.write_bytes(b"")
            old = b""
        elif scenario == "recovery-key-create-error":
            key.unlink()
            pending.unlink()
        elif (
            scenario
            in {
                "recovery-register-nonce-error",
                "recovery-register-nonce-refused",
                "recovery-register-nonce-http-error",
            }
            or contact
        ):
            pending.unlink()

        config = path / "nginx.conf"
        log_level = "emerg" if filtered else ("error" if quiet else "debug")
        contact_directive = "autocert_contact fixture@example.test;" if contact else ""
        config.write_text(
            f"""
daemon off;
master_process off;
env RECOVERY_CONNECT_TRIGGER;
env RECOVERY_STAT_TRIGGER;
env AUTOCERT_TEST_BOOTSTRAP_COMPLETED;
pid {path}/nginx.pid;
error_log {log} {log_level};
events {{ worker_connections 64; }}
http {{
    autocert_ca {ca.base}/directory;
    autocert_ca_trusted_certificate {cert};
    autocert_ca_issuance_certificate {cert};
    autocert_store_path {path}/store;
    {contact_directive}
    autocert_profile {CLASSIC};
    server {{ listen unix:{path}/nginx.sock ssl; listen unix:{path}/http.sock;
        server_name {NAME}; autocert on;
    }}
}}
""",
            encoding="ascii",
        )
        args = [nginx, "-p", str(path), "-c", str(config), "-e", str(log)]
        crash = scenario == "recovery-rename-crash"
        fault = faults.get(scenario)
        env = (
            recovery_fault_hook(path, key.parent, pending_inode, fault, ca.server_port)
            if fault is not None
            else None
        )
        if filtered:
            env = {**(env if env is not None else os.environ)}
            env["AUTOCERT_TEST_BOOTSTRAP_COMPLETED"] = "1"
        proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, env=env)
        cleanup.callback(stop_nginx, proc)

        if filtered:
            posts = {
                "recovery-key-recheck-error": 1,
                "recovery-rename-error": 2,
                "recovery-sync-error": 2,
                "recovery-unknown": 2,
            }.get(scenario, 0)
            wait_for(
                lambda: (
                    (path / "nginx.pid").exists() and len(ca.account_posts) >= posts
                ),
                proc,
                ca,
                log,
                "filtered recovery reached its probe",
            )
            wait_for(
                lambda: "autocert: test bootstrap pass completed" in log.read_text(),
                proc,
                ca,
                log,
                "filtered recovery completed its failure path",
            )
            if scenario == "recovery-sync-error":
                deadline = time.monotonic() + 31.5
                while time.monotonic() < deadline:
                    assert proc.poll() is None, "nginx exited before retry deadline"
                    assert len(ca.account_posts) == posts, (
                        "failed directory sync retried account bootstrap"
                    )
                    assert not ca.failures, ca.failures
                    time.sleep(0.1)
            stop_nginx_checked(proc, ca)
            assert len(ca.account_posts) == posts, ca.account_posts
            assert not ca.orders, "filtered failure issued an order"
            if orphaned:
                assert not key.exists() and legacy.read_bytes() == old
            else:
                assert key.read_bytes() == (
                    new if scenario == "recovery-sync-error" else old
                )
            assert pending.exists() == (
                scenario not in {"recovery-sync-error", "recovery-migration-stat-error"}
            )
            filtered_error = {
                "recovery-key-open-error": "open account key",
                "recovery-symlink": "open pending account key",
                "recovery-next-only": "pending account key has no account.key",
                "recovery-key-recheck-error": (
                    "account key files changed during recovery"
                ),
                "recovery-rename-error": "promote pending account key failed",
                "recovery-sync-error": (
                    "fsync account key directory after recovery failed"
                ),
                "recovery-unknown": "neither account key exists at the CA",
                "recovery-migration-stat-error": "stat pending account key failed",
            }[scenario]
            assert filtered_error not in log.read_text(), (
                "error passed the configured emerg log filter"
            )
            assert not ca.failures, ca.failures
            print(f"PASS {label}: {posts} account POST(s), key state verified")
            return

        if crash:
            assert proc.wait(timeout=14) == 84, (
                "post-rename fsync fault was not reached"
            )
            assert not pending.exists() and key.read_bytes() == new
            assert not ca.orders, "orders started before the directory sync"
            assert "ACME account registered" not in log.read_text()
            for sock in ("nginx.sock", "http.sock"):
                (path / sock).unlink(missing_ok=True)
            proc = subprocess.Popen(args, stdout=subprocess.DEVNULL)
            cleanup.callback(stop_nginx, proc)

        expected = {
            "recovery-next-only": "pending account key has no account.key",
            "recovery-readable": "has group/other permissions",
            "recovery-symlink": "open pending account key",
            "recovery-unknown": "neither account key exists at the CA",
            "recovery-transient": "account key recovery failed, status 503",
            "recovery-peer-closed": "account key recovery failed, status 0",
            "recovery-empty-response": "account key recovery failed, status 200",
            "recovery-nonobject-response": "account key recovery failed, status 200",
            "recovery-malformed-response": "account key recovery failed, status 200",
            "recovery-status-same-length-name": None,
            "recovery-status-nonstring": "account key recovery failed, status 200",
            "recovery-status-duplicate": "account key recovery failed, status 200",
            "recovery-status-wrong-value": "account key recovery failed, status 200",
            "recovery-no-location": "account key recovery failed, status 200",
            "recovery-location-same-length-name": (
                "account key recovery failed, status 200"
            ),
            "recovery-location-duplicate": "account key recovery failed, status 200",
            "recovery-location-other-origin": "account key recovery failed, status 200",
            "recovery-location-unsafe": "account key recovery failed, status 200",
            "recovery-no-nonce": "account key recovery failed, status 200",
            "recovery-empty-nonce": "account key recovery failed, status 200",
            "recovery-invalid-nonce": "account key recovery failed, status 200",
            "recovery-short-nonce": "account key recovery failed, status 200",
            "recovery-bad-nonce-no-nonce": "account key recovery failed, status 400",
            "recovery-bad-nonce-empty": "account key recovery failed, status 400",
            "recovery-bad-nonce-invalid": "account key recovery failed, status 400",
            "recovery-deactivated": "account key recovery failed, status 200",
            "recovery-bad-alg": "account key recovery failed, status 400",
            "recovery-current-bad-alg": "account key recovery failed, status 400",
            "recovery-bad-alg-ec": "account key recovery failed, status 400",
            "recovery-next-rejected": "account key recovery failed, status 400",
            "recovery-bad-nonce-twice": "account key recovery failed, status 400",
            "recovery-switch-after-bad-nonce-twice": (
                "account key recovery failed, status 400"
            ),
            "recovery-accounts-dir-mode": (
                "accounts directory is writable by group/other"
            ),
            "recovery-per-ca-dir-mode": (
                "per-CA account directory is writable by group/other"
            ),
            "recovery-empty-key": f'account key "{key}" bad size',
            "recovery-key-open-error": f'open account key "{key}" failed',
            "recovery-key-create-error": (
                f'create account key stage "account.key.next.tmp" for "{key}" failed'
            ),
            "recovery-key-recheck-error": "account key files changed during recovery",
            "recovery-recheck-nonregular": "account key files changed during recovery",
            "recovery-recheck-inode": "account key files changed during recovery",
            "recovery-recheck-mode": "account key files changed during recovery",
            "recovery-recheck-owner": "account key files changed during recovery",
            "recovery-pending-recheck-error": (
                "account key files changed during recovery"
            ),
            "recovery-pending-stat-error": (
                "stat pending account key failed; refusing migration"
            ),
            "recovery-migration-stat-error": (
                "stat pending account key failed; refusing migration"
            ),
            "recovery-pending-inplace": "account key files changed during recovery",
            "recovery-pending-inplace-discard": (
                "account key files changed during recovery"
            ),
            "recovery-current-inplace": "account key files changed during recovery",
            "recovery-current-inplace-promote": (
                "account key files changed during recovery"
            ),
            "recovery-current-private-mismatch": (
                "account key files changed during recovery"
            ),
            "recovery-pending-private-mismatch": (
                "account key files changed during recovery"
            ),
            "recovery-pending-corrupt": "account key files changed during recovery",
            "recovery-pending-reopen-error": (
                "account key files changed during recovery"
            ),
            "recovery-pending-swap": "account key files changed during recovery",
            "recovery-pending-fifo": "account key files changed during recovery",
            "recovery-rename-error": "promote pending account key failed",
            "recovery-discard-error": "discard pending account key failed",
            "recovery-sync-error": "fsync account key directory after recovery failed",
        }.get(scenario)
        fault_marker = {
            "recovery-key-open-error": "fixture failed account key openat",
            "recovery-key-create-error": "fixture failed account key openat",
            "recovery-key-recheck-error": "fixture failed account key fstatat",
            **dict.fromkeys(
                (
                    "recovery-recheck-nonregular",
                    "recovery-recheck-inode",
                    "recovery-recheck-mode",
                    "recovery-recheck-owner",
                ),
                "fixture mutated account key fstatat",
            ),
            "recovery-pending-recheck-error": "fixture failed account key fstatat",
            "recovery-pending-stat-error": "fixture failed account key fstatat",
            "recovery-migration-stat-error": "fixture failed account key fstatat",
            "recovery-pending-reopen-error": "fixture failed account key openat",
            "recovery-pending-swap": (
                "fixture swapped pending account key before reopen"
            ),
            "recovery-pending-fifo": (
                "fixture swapped pending account key before reopen"
            ),
            "recovery-discard-error": "fixture failed pending account key unlinkat",
        }.get(scenario)
        if scenario in RECOVERY_NONCE_ERRORS:
            expected = 'autocert: connect to "127.0.0.1" failed'
            fault_marker = "fixture refused account nonce connect"
        elif scenario in RECOVERY_NONCE_HTTP_ERRORS:
            expected = (
                "account key recovery failed, status 503"
                if scenario == "recovery-retry-nonce-http-error"
                else "no Replay-Nonce on newAccount retry"
            )
        elif scenario == "recovery-register-nonce-error":
            expected = "no Replay-Nonce on newAccount retry"
        if expected is not None:

            def reported_failure():
                messages = log.read_text()
                if scenario in RECOVERY_NONCE_ERRORS | RECOVERY_NONCE_HTTP_ERRORS:
                    limit = 2 if scenario == "recovery-retry-nonce-http-error" else 1
                    assert len(ca.account_posts) <= limit, (
                        "nonce failure allowed another account POST",
                        ca.requests,
                    )
                if scenario == "recovery-key-create-error":
                    assert not key.exists(), (
                        "account key was created after a create failure"
                    )
                assert "ACME account registered" not in messages, (
                    f"{scenario} registered before reporting the expected failure"
                )
                return expected in messages

            wait_for(reported_failure, proc, ca, log, expected)
            if scenario in REGISTER_NONCE_FAILS:
                # The failed request must be the newNonce GET, not a re-POST.
                assert "newAccount badNonce, re-fetching nonce" in log.read_text()
                # Settle, then count what the module sent: a re-POST after the
                # failure may be refused or rejected before the CA records it.
                time.sleep(1)
                sent = log.read_text()
                assert sent.count("autocert: request POST ") == 1, (
                    "account POST after the failed nonce fetch"
                )
                assert sent.count("autocert: request GET ") == 3, "unexpected GET"
                assert not ca.failures, ca.failures
            elif scenario == "recovery-retry-nonce-error":
                # The refused connect must be the retry POST with the nonce
                # from the error: two POSTs started and no second newNonce GET.
                sent = log.read_text()
                before = sent.split("fixture refused account nonce connect")[0]
                last = before.rsplit("autocert: request ", 1)[1]
                assert last.startswith("POST "), ("refused request", last[:80])
                assert sent.count("autocert: request POST ") == 2, "no retry POST"
                assert len(ca.nonce_gets) == 1, ca.requests
            if scenario in faults and scenario not in {
                "recovery-migration-stat-error",
                "recovery-pending-stat-error",
            }:
                terminal_error = (
                    "could not start ACME account registration for"
                    if scenario
                    in {
                        "recovery-key-open-error",
                        "recovery-key-create-error",
                        "recovery-pending-stat-error",
                    }
                    else "ACME account registration failed for"
                )
                wait_for(
                    lambda: terminal_error in log.read_text(),
                    proc,
                    ca,
                    log,
                    terminal_error,
                )
            retrying = "retrying bootstrap for the dead CA(s)"
            if scenario == "recovery-rename-error":
                wait_for(lambda: retrying in log.read_text(), proc, ca, log, retrying)
            elif scenario in {"recovery-bad-alg", "recovery-current-bad-alg"}:
                deadline = time.monotonic() + 8
                while time.monotonic() < deadline:
                    assert proc.poll() is None, "nginx exited before retry observation"
                    assert retrying not in log.read_text(), "rejected key type retried"
                    time.sleep(0.1)
                stop_nginx_checked(proc, ca)
            elif scenario == "recovery-bad-alg-ec":
                wait_for(lambda: retrying in log.read_text(), proc, ca, log, retrying)
                stop_nginx_checked(proc, ca)
            elif scenario == "recovery-sync-error":
                stop_nginx_checked(proc, ca)
                assert retrying not in log.read_text(), "failed directory sync retried"
            if fault_marker is not None:
                stop_nginx_checked(proc, ca)
                assert log.read_text().splitlines().count(fault_marker) == 1, (
                    f"expected one fault marker {fault_marker!r} in {scenario}"
                )
            assert "ACME account registered" not in log.read_text()
            assert not ca.orders
        else:

            def issued():
                if scenario == "recovery-sync-interrupted":
                    assert "fsync account key directory after recovery failed" not in (
                        log.read_text()
                    ), "interrupted directory fsync did not retry"
                certificate_ready = (path / "store" / NAME / "fullchain.pem").is_file()
                if certificate_ready and scenario == "recovery-sync-interrupted":
                    assert (
                        log.read_text()
                        .splitlines()
                        .count("fixture completed directory fsync retry")
                        == 1
                    ), "issuance preceded a successful directory fsync retry"
                return certificate_ready

            wait_for(issued, proc, ca, log, "issue with recovered key")
            assert ca.account[2] == ca.active_key
            assert len(ca.orders) == 1

        if scenario == "recovery-sync-interrupted":
            marker = "fixture interrupted directory fsync"
            assert log.read_text().splitlines().count(marker) == 1, (
                "expected exactly one interrupted directory fsync"
            )
            marker = "fixture completed directory fsync retry"
            assert log.read_text().splitlines().count(marker) == 1, (
                "expected exactly one successful directory fsync retry"
            )

        probes = {
            "recovery-old": ["old"],
            "recovery-old-quiet": ["old"],
            "recovery-next": ["old", "next"],
            "recovery-unknown": ["old", "next"],
            "recovery-transient": ["old"],
            "recovery-peer-closed": ["old"],
            "recovery-empty-response": ["old"],
            "recovery-nonobject-response": ["old"],
            "recovery-malformed-response": ["old"],
            "recovery-status-same-length-name": ["old"],
            "recovery-status-nonstring": ["old"],
            "recovery-status-duplicate": ["old"],
            "recovery-status-wrong-value": ["old"],
            "recovery-no-location": ["old"],
            "recovery-location-same-length-name": ["old"],
            "recovery-location-duplicate": ["old"],
            "recovery-location-other-origin": ["old"],
            "recovery-location-unsafe": ["old"],
            "recovery-no-nonce": ["old"],
            "recovery-empty-nonce": ["old"],
            "recovery-invalid-nonce": ["old"],
            "recovery-short-nonce": ["old"],
            "recovery-valid-nonce-symbols": ["old"],
            # badNonce without a usable nonce: one newNonce GET, one re-probe.
            "recovery-bad-nonce-no-nonce": ["old", "old"],
            "recovery-bad-nonce-empty": ["old", "old"],
            "recovery-bad-nonce-invalid": ["old", "old"],
            "recovery-deactivated": ["old"],
            "recovery-bad-alg": ["old", "next"],
            "recovery-current-bad-alg": ["old"],
            "recovery-bad-alg-ec": ["old", "next"],
            "recovery-next-rejected": ["old", "next"],
            "recovery-bad-nonce": ["old", "old"],
            "recovery-bad-nonce-twice": ["old", "old"],
            "recovery-switch-after-bad-nonce": ["old", "old", "next", "next"],
            "recovery-switch-after-bad-nonce-twice": ["old", "old", "next", "next"],
            "recovery-switch-nonce-error": ["old"],
            "recovery-retry-nonce-error": ["old"],
            "recovery-register-nonce-error": ["old"],
            "recovery-register-nonce-refused": ["old"],
            "recovery-switch-nonce-http-error": ["old"],
            "recovery-retry-nonce-http-error": ["old", "old"],
            "recovery-register-nonce-http-error": ["old"],
            "recovery-key-recheck-error": ["old"],
            "recovery-recheck-nonregular": ["old"],
            "recovery-recheck-inode": ["old"],
            "recovery-recheck-mode": ["old"],
            "recovery-recheck-owner": ["old"],
            "recovery-pending-recheck-error": ["old"],
            "recovery-pending-inplace": ["old", "next"],
            "recovery-pending-inplace-discard": ["old"],
            "recovery-current-inplace": ["old"],
            "recovery-current-inplace-promote": ["old", "next"],
            "recovery-current-private-mismatch": ["old"],
            "recovery-pending-private-mismatch": ["old", "next"],
            "recovery-pending-corrupt": ["old", "next"],
            "recovery-pending-reopen-error": ["old", "next"],
            "recovery-pending-swap": ["old", "next"],
            "recovery-pending-fifo": ["old", "next"],
            "recovery-rename-error": ["old", "next"],
            "recovery-discard-error": ["old"],
            "recovery-register-contact": ["old"],
            "recovery-rename-crash": ["old", "next", "next"],
            "recovery-sync-interrupted": ["old", "next"],
            "recovery-sync-error": ["old", "next"],
        }.get(scenario, [])
        assert [name for name, _, _ in ca.account_posts] == probes, ca.account_posts
        if scenario == "recovery-next":
            # The reachable switch path must fetch a nonce before probing next.
            assert ca.requests[:4] == [
                ("GET", "nonce"),
                ("POST", "old"),
                ("GET", "nonce"),
                ("POST", "next"),
            ], ca.requests
            assert ca.account_posts[1][2] == ca.nonce_gets[1]
        elif scenario in RECOVERY_NONCE_HTTP_ERRORS:
            if scenario == "recovery-retry-nonce-http-error":
                assert ca.nonce_errors == 0
                assert ca.requests == [
                    ("GET", "nonce"),
                    ("POST", "old"),
                    ("POST", "old"),
                ], ca.requests
                assert ca.account_posts[1][2] == ca.bad_nonce_response
            else:
                assert ca.nonce_errors == 1
                assert len(ca.nonce_gets) == 1
                assert ca.requests == [
                    ("GET", "nonce"),
                    ("POST", "old"),
                    ("GET", "nonce"),
                ], ca.requests
        elif scenario == "recovery-register-nonce-error":
            assert ca.nonce_errors == 1
            assert ca.requests == [
                ("GET", "nonce"),
                ("POST", "old"),
                ("GET", "nonce"),
            ], ca.requests
        elif scenario in {
            "recovery-bad-nonce-no-nonce",
            "recovery-bad-nonce-empty",
            "recovery-bad-nonce-invalid",
        }:
            assert ca.requests == [
                ("GET", "nonce"),
                ("POST", "old"),
                ("GET", "nonce"),
                ("POST", "old"),
            ], ca.requests
            assert ca.account_posts[1][2] == ca.nonce_gets[1]
        elif scenario == "recovery-bad-nonce":
            # A response nonce is reused directly; no newNonce GET intervenes.
            assert ca.requests[:3] == [
                ("GET", "nonce"),
                ("POST", "old"),
                ("POST", "old"),
            ], ca.requests
        elif scenario in {
            "recovery-switch-after-bad-nonce",
            "recovery-switch-after-bad-nonce-twice",
        }:
            assert ca.requests == [
                ("GET", "nonce"),
                ("POST", "old"),
                ("POST", "old"),
                ("GET", "nonce"),
                ("POST", "next"),
                ("POST", "next"),
            ], ca.requests
            assert ca.account_posts[1][2] == ca.bad_nonce_response
            assert ca.account_posts[2][2] == ca.nonce_gets[1]
            assert ca.account_posts[3][2] == ca.pending_bad_nonce_response
        if scenario.startswith("recovery-bad-nonce") and scenario not in {
            "recovery-bad-nonce-no-nonce",
            "recovery-bad-nonce-empty",
            "recovery-bad-nonce-invalid",
        }:
            assert ca.account_posts[1][2] == ca.bad_nonce_response
        if crash:
            restart_data = json.loads(ca.account_posts[-1][1])
            assert restart_data == {"termsOfServiceAgreed": True}
            assert restart_data["termsOfServiceAgreed"] is True
        if orphaned:
            assert not key.exists() and legacy.read_bytes() == old
        elif scenario == "recovery-key-create-error":
            assert not key.exists() and not legacy.exists()
        else:
            renamed = ca.active_key == next_spki and (
                expected is None or scenario == "recovery-sync-error"
            )
            assert key.read_bytes() == (
                ca.changed_current
                if scenario
                in {"recovery-current-inplace", "recovery-current-inplace-promote"}
                or scenario == "recovery-current-private-mismatch"
                else new
                if renamed
                else old
            )
            assert stat.S_IMODE(key.stat().st_mode) == 0o600
        if expected is None or scenario in {
            "recovery-sync-error",
            "recovery-key-create-error",
            "recovery-register-nonce-error",
            "recovery-register-nonce-refused",
            "recovery-register-nonce-http-error",
            "recovery-migration-stat-error",
        }:
            assert not pending.exists() and not pending.is_symlink()
        elif scenario == "recovery-pending-fifo":
            assert stat.S_ISFIFO(pending.stat().st_mode)
            assert stat.S_IMODE(pending.stat().st_mode) == 0o600
        else:
            if scenario == "recovery-pending-swap":
                assert pending.stat().st_ino == replacement_inode
            assert pending.read_bytes() == (
                ca.changed_pending
                if scenario
                in {
                    "recovery-pending-inplace",
                    "recovery-pending-inplace-discard",
                    "recovery-pending-corrupt",
                    "recovery-pending-private-mismatch",
                }
                else new
            )
            if scenario == "recovery-symlink":
                assert pending.is_symlink()
            else:
                assert stat.S_IMODE(pending.stat().st_mode) == (
                    0o644 if scenario == "recovery-readable" else 0o600
                )
        assert ("generating account key" in log.read_text()) == (
            scenario == "recovery-key-create-error"
        )
        if quiet:
            messages = log.read_text()
            assert "grandfathered" not in messages, "account warning ignored log level"
            assert "loaded account key" not in messages
            assert "read account key PEM" not in messages
        assert not ca.failures, ca.failures
    print(
        f"PASS {scenario}: {len(ca.account_posts)} account POST(s), key state verified"
    )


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
        if scenario == "p384-eab-existing":
            ca.existing_account_spki = public_spki(account_key)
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
        assert log.read_text().count(EAB_NOTICE) == int(scenario in EAB_LOOKUP_CASES)
        assert account_key.read_bytes() == planted, "account.key was rewritten"
        assert "generating account key" not in log.read_text()
        assert not ca.failures, ca.failures
    if peers:
        print("PASS bootstrap retry: terminal CA skipped, both retryable CAs issued")
    print(f"PASS {scenario}: {len(ca.verified)} JWS verified, account.key unchanged")


def check_mldsa_case(scenario, path, log, proc, ca, account_key, peers):
    if scenario in {"p384-eab-created", "p384-eab-missing"}:
        wait_for(
            lambda: "ACME account registration failed" in log.read_text(),
            proc,
            ca,
            log,
            f"{scenario}: existing-account lookup unexpectedly succeeded",
        )
        assert len(ca.account_posts) == 1, ca.account_posts
        assert not ca.created and not ca.finalized, ca.created
        return
    if scenario in {"mldsa-bad-alg", "mldsa-bad-nonce-twice", "mldsa-44"}:
        marker = (
            "autocert: parse account key"
            if scenario == "mldsa-44"
            else f"ACME account registration failed for {ca.base}/directory"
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
        posts = {"mldsa-bad-alg": 1, "mldsa-bad-nonce-twice": 2}.get(scenario, 0)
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
    assert len(ca.account_posts) == (
        2 if scenario in MLDSA_NONCE_RETRY or scenario == "p384-eab-existing" else 1
    )
    assert len(ca.order_posts) == (2 if scenario in MLDSA_NONCE_RETRY else 0)
    assert ca.created == [CLASSIC] and ca.finalized == [CLASSIC], ca.created
    assert len(ca.key_authorizations) == 1, ca.key_authorizations
    assert ca.eab_checked == (1 if scenario == "mldsa-eab" else 0), ca.eab_checked
    assert set(ca.verified) == {ca.expect_alg} and len(ca.verified) >= 5, ca.verified
    grandfathered = "grandfathered" in log.read_text()
    assert grandfathered == (scenario == "p256-account"), grandfathered


ROLLOVER_DISABLED = {
    "roll-default",
    "roll-off",
    "roll-mixed",
    "roll-other-ca",
    "roll-no-endpoint",
    "roll-foreign-url",
    "roll-key-change-fragment",
    "roll-key-change-bad-escape",
    "roll-stage-restart",
    "roll-stage-cleanup-error",
    "roll-reload",
}
# Stage faults: (fixture STAGE_FAULT, source log line).
ROLLOVER_STAGE_FAULTS = {
    "roll-stage-chmod-error": ("STAGE_FCHMOD", "fchmod account key"),
    "roll-stage-write-error": ("STAGE_WRITE", "write account key"),
    "roll-stage-sync-error": ("STAGE_FSYNC", "fsync account key"),
    "roll-stage-close-error": ("STAGE_CLOSE", "close account key"),
    "roll-stage-unlink-error": ("STAGE_UNLINKAT", "remove pending key stage failed"),
    "roll-stage-cleanup-error": (
        "STAGE_UNLINKAT",
        'remove leftover account key stage "account.key.next.tmp" failed',
    ),
}
KEY_CHANGE_NOT_STARTED = "could not start ACME account keyChange: "
# The change cannot start in this process: orders for the CA wait. The cause
# is logged as "<cause>; orders for this CA wait".
ROLLOVER_HELD = {
    "roll-account-dup": "cannot roll over an unverified account URL",
    "roll-post-unavailable": "account rollover keygen thread unavailable",
    "roll-pool-missing": 'account rollover needs the "default" thread pool, '
    "which is not running",
    "roll-keygen-error": KEY_CHANGE_NOT_STARTED + "key generation failed",
    "roll-memory-error": KEY_CHANGE_NOT_STARTED + "no memory",
    "roll-jwk-error": KEY_CHANGE_NOT_STARTED + "building the request failed",
    "roll-post-start-error": KEY_CHANGE_NOT_STARTED + "sending the request failed",
    **dict.fromkeys(
        (
            "roll-create-error",
            "roll-dir-sync-error",
            "roll-parent-sync-error",
            "roll-stat-error",
            "roll-stage-chmod-error",
            "roll-stage-write-error",
            "roll-stage-sync-error",
            "roll-stage-close-error",
            "roll-stage-unlink-error",
            "roll-long-kid",
        ),
        KEY_CHANGE_NOT_STARTED + "saving the new key failed",
    ),
    # The same hold, with a certificate already in use or beside another CA.
    "roll-hold-serves": "account rollover keygen thread unavailable",
    "roll-hold-other-ca": "account rollover keygen thread unavailable",
}
# A library without ML-DSA-65: nginx refuses the named directive. These hide the
# algorithm with a preload, so the server must load libcrypto dynamically:
# run-distro.sh runs them, run.sh (static OpenSSL) cannot.
NO_MLDSA = {
    "unavailable": "autocert_pqc_profile",
    "roll-no-provider": "autocert_pqc_account_rollover",
}
ROLLOVER_CONFIG_ERRORS = {
    "roll-no-profile": "autocert_pqc_account_rollover requires autocert_pqc_profile",
    "roll-require": '"autocert_pqc require" cannot be enforced',
}
ROLLOVER_PQ = {
    "roll-fresh",
    "roll-hold-retry",
    "roll-late",
    "roll-rebind",
    "roll-error",
    "roll-retry",
    "roll-recovery-start-error",
    "roll-nonce-limit",
    "roll-p256",
    "roll-eab",
    "roll-bad-nonce",
    "roll-bad-nonce-408",
    "roll-bad-nonce-500",
    "roll-bad-nonce-duplicate-type",
    "roll-proxy-problem",
    "roll-server-internal",
    "roll-no-location",
    "roll-same-conflict",
    "roll-same-conflict-type-single",
    "roll-conflict-equivalent",
    "roll-conflict-dot-segment",
    "roll-conflict-bad-escape",
    "roll-conflict-kid-dot-segment",
    "roll-wrong-location",
    "roll-duplicate-location",
    "roll-crash",
    "roll-parent-sync-interrupted",
    "roll-old-alg-dropped",
    "roll-pending-equivalent",
    "roll-replay-equivalent",
    "roll-key-change-query",
}
ROLLOVER_MARKERS = {
    "roll-marker-other",
    "roll-marker-version",
    "roll-marker-classical",
    "roll-marker-origin",
    "roll-marker-unsafe",
    "roll-unmarked-old-alg",
    "roll-marker-both-alg",
    "roll-marker-both-mldsa",
    "roll-marker-old-bad-key",
    "roll-marker-both-bad-key",
}
ROLLOVER = sorted(
    ROLLOVER_DISABLED
    | ROLLOVER_CONFIG_ERRORS.keys()
    | ROLLOVER_HELD.keys()
    | ROLLOVER_PQ
    | {
        "roll-unsupported",
        "roll-no-algorithms",
        "roll-conflict",
        "roll-conflict-fragment",
        "roll-conflict-invalid-byte",
        "roll-conflict-compare-fault",
        "roll-conflict-type-empty",
        "roll-conflict-bad-nonce",
        "roll-same-conflict-bad-nonce",
        "roll-conflict-dup-type",
        "roll-same-conflict-dup-type",
        "roll-conflict-type-single",
        "roll-conflict-type-number",
        "roll-conflict-not-json",
        "roll-conflict-other-origin",
        "roll-off-unresolved",
        "roll-rebind-unapplied",
        "roll-pending-other",
        "roll-pending-kid-dot-segment",
        "roll-replay-conflict",
        "roll-publish-collision",
        "roll-replay-sync-error",
    }
    | KEY_CHANGE_REJECTIONS.keys()
    | KEY_CHANGE_REPLAY_REJECTIONS.keys()
    | KEY_CHANGE_UNCERTAIN_PROBLEMS.keys()
    | ROLLOVER_MARKERS
)


class RolloverHandler(MldsaHandler):
    def do_GET(self):
        ca = self.server
        if self.path == "/nonce":
            ca.nonce_gets.append(self.reply(204, b""))
            return

        assert self.path == "/directory"
        directory = {
            "newNonce": ca.base + "/nonce",
            "newAccount": ca.base + "/account",
            "newOrder": ca.base + "/new-order",
        }
        if ca.scenario != "roll-no-endpoint":
            directory["keyChange"] = ca.base + ca.key_change_target
        if ca.scenario == "roll-key-change-fragment":
            # Not a request target: the module must treat it as missing.
            directory["keyChange"] += "#roll"
        if ca.scenario == "roll-key-change-bad-escape":
            # "%ZZ" is no percent escape, so the URL is no request target.
            directory["keyChange"] += "%ZZ"
        if ca.scenario == "roll-foreign-url":
            directory["keyChange"] = "https://127.0.0.1:1/key-change"
        self.reply(200, directory)

    def record_account_key(self, account):
        ca = self.server
        if ca.original_spki is None:
            assert ca.scenario == "roll-fresh" and account[0] == "ES384"
            ca.original_spki = public_spki(ca.key_file)
            ca.original_pem = ca.key_file.read_bytes()
        accepted = ca.applied_spki or ca.original_spki
        if ca.account is None and account[2] == accepted:
            ca.account = account

    def account_lookup(self, payload):
        ca = self.server
        data = json.loads(payload)
        only_existing = data == {"onlyReturnExisting": True}
        ca.account_posts.append((only_existing, self.account_key[0]))
        if (
            (ca.scenario == "roll-old-alg-dropped" and ca.changes)
            or ca.scenario == "roll-unmarked-old-alg"
        ) and self.account_key[0] in EC_JOSE:
            # The CA applied the change, then stopped accepting the old
            # algorithm before nginx learned the outcome. Without a marker,
            # the pending key was never submitted and must not be probed.
            self.reply(400, {**BAD_ALG, "algorithms": ["ML-DSA-65"]})
            return
        if ca.scenario in {"roll-marker-old-bad-key", "roll-marker-both-bad-key"}:
            # No probe may replace the old key before one confirms the
            # pending key.
            assert ca.key_file.read_bytes() == ca.original_pem, (
                "old key replaced before a probe confirmed the pending key"
            )
            if (
                ca.scenario == "roll-marker-both-bad-key"
                or self.account_key[0] in EC_JOSE
            ):
                # RFC 8555 6.2: the CA refuses the old public key itself.
                # In old-bad-key it applied the marked key; in
                # both-bad-key it refuses the pending key too.
                self.reply(400, BAD_PUBLIC_KEY)
                return
        if ca.scenario in {"roll-marker-both-alg", "roll-marker-both-mldsa"}:
            # The CA now accepts neither the old nor the pending algorithm.
            self.reply(400, {**BAD_ALG, "algorithms": ["RS256"]})
            return
        if only_existing and ca.rebound and self.account_key[2] == ca.original_spki:
            self.reply(200, {"status": "valid"}, location="/another-account")
            return
        if (
            ca.scenario == "roll-replay-conflict"
            and only_existing
            and self.account_key[2] != ca.original_spki
        ):
            # The pending key names another account.
            self.reply(200, {"status": "valid"}, location="/another-account")
            return
        if only_existing:
            if self.account_key != ca.account:
                self.reply(
                    400, {"type": "urn:ietf:params:acme:error:accountDoesNotExist"}
                )
                return
        else:
            assert self.account_key == ca.account, (
                "registration would create another account"
            )
            expected = {"termsOfServiceAgreed": True}
            if ca.scenario == "roll-eab":
                self.check_eab(data)
                expected["externalAccountBinding"] = data["externalAccountBinding"]
            assert data == expected
        status = 201 if ca.scenario == "roll-fresh" and not only_existing else 200
        headers = (
            (("Location", ca.base + "/account-id"),)
            if ca.scenario == "roll-account-dup"
            else ()
        )
        location = ca.account_path
        if ca.scenario == "roll-pending-other" and only_existing:
            # The CA applied the change but names another account URL.
            location = "/another-account"
        if (
            ca.scenario in {"roll-pending-equivalent", "roll-replay-equivalent"}
            and only_existing
        ):
            # Probes name the account URL with an escaped unreserved
            # character, which is the same account.
            location = "/%61ccount-id"
        if ca.scenario == "roll-pending-kid-dot-segment" and only_existing:
            # The stored account URL in another spelling. Both URLs have a
            # dot segment, so recovery cannot compare them.
            location = "/x/%2E%2E/account-id"
        ca.account_nonce = self.reply(
            status, {"status": "valid"}, location=location, headers=headers
        )

    def verify_key_change(self, payload):
        ca = self.server
        env = json.loads(payload)
        assert set(env) == {"protected", "payload", "signature"}
        meta = json.loads(canonical_b64(env["protected"]))
        assert set(meta) == {"url", "alg", "jwk"}, "inner JWS has unexpected members"
        assert meta["url"] == ca.base + ca.key_change_target
        assert meta["alg"] == "ML-DSA-65", "inner JWS algorithm is not ML-DSA-65"
        spki = jws_key(meta["alg"], meta["jwk"])
        data = json.loads(canonical_b64(env["payload"]))
        assert data == {
            "account": ca.base + ca.account_path,
            "oldKey": ca.account[1],
        }, "inner JWS does not bind the existing account and its old key"
        verify_jws(
            meta["alg"],
            spki,
            f"{env['protected']}.{env['payload']}".encode(),
            canonical_b64(env["signature"]),
            ca.path,
        )

        assert ca.account[0] in EC_JOSE and ca.original_spki == ca.account[2]
        assert ca.key_file.read_bytes() == ca.original_pem, (
            "old key changed before CA reply"
        )
        pending = ca.key_file.with_name("account.key.next")
        assert stat.S_IMODE(pending.stat().st_mode) == 0o600
        assert pending.read_bytes().startswith(
            f"# nginx-autocert-keyChange 1 {ca.base}{ca.account_path}\n".encode()
        ), "pending key does not retain the original account URL"
        assert not pending.with_name("account.key.next.tmp").exists(), (
            "incomplete pending key stage remained visible at submission"
        )
        assert public_spki(pending) == spki, "the submitted key is not the pending key"
        return meta["alg"], meta["jwk"], spki

    def key_change(self, payload, nonce):
        ca = self.server
        candidate = self.verify_key_change(payload)
        ca.changes.append((payload, nonce))
        assert not ca.order_attempts, "an order started before account rollover settled"
        if ca.scenario == "roll-parent-sync-interrupted":
            notes = (ca.path / "error.log").read_text()
            assert "fixture flushed account key parent after interrupt" in notes, (
                "keyChange sent before the interrupted parent fsync succeeded"
            )
        if ca.pending_account is None:
            ca.pending_account = candidate
        assert ca.pending_account == candidate, (
            "keyChange replay generated a different key"
        )
        if (
            ca.scenario in {"roll-bad-nonce", "roll-nonce-limit"}
            and len(ca.changes) <= 2
        ):
            if len(ca.changes) == 1:
                assert nonce == ca.account_nonce, "keyChange missed the account nonce"
                ca.fresh.clear()
                self.reply(400, BAD_NONCE, fresh=True)
                return
            assert len(ca.changes) == 2, "keyChange exhausted its single retry"
            check_nonce_retry(ca.changes[0], ca.changes[1], ca.fresh)
            if ca.scenario == "roll-nonce-limit":
                self.reply(400, BAD_NONCE)
                return

        if ca.scenario in {"roll-unsupported", "roll-no-algorithms"}:
            algorithms = (
                ["ES256", False, "line\nforge", "x" * 300, "ES384"]
                if ca.scenario == "roll-unsupported"
                else ["line\nforge", "x" * 300]
            )
            self.reply(400, {**BAD_ALG, "algorithms": algorithms})
            return
        rejection = KEY_CHANGE_REJECTIONS.get(
            ca.scenario, KEY_CHANGE_UNCERTAIN_PROBLEMS.get(ca.scenario)
        )
        if len(ca.changes) == 2:
            rejection = KEY_CHANGE_REPLAY_REJECTIONS.get(ca.scenario, rejection)
        if rejection is not None:
            if ca.scenario == "roll-problem-json-media-type":
                self.reply(*rejection, error_media="application/json")
            else:
                self.reply(*rejection)
            return
        if ca.scenario == "roll-replay-conflict" and len(ca.changes) == 2:
            self.reply(409, {}, location="/another-account")
            return
        if ca.scenario in {
            "roll-conflict",
            "roll-conflict-fragment",
            "roll-conflict-invalid-byte",
            "roll-conflict-compare-fault",
        }:
            # A fragment or a byte outside the URI grammar makes the URL
            # incomparable, so it proves nothing. In compare-fault the
            # module's comparison fails as if out of memory.
            location = {
                "roll-conflict-fragment": "/another-account#frag",
                "roll-conflict-invalid-byte": "/another|account",
            }
            self.reply(409, {}, location=location.get(ca.scenario, "/another-account"))
            return
        conflict_problem = {
            # An empty type names no problem, so it is ambiguous.
            "roll-conflict-type-empty": ("/another-account", {"type": ""}),
            "roll-conflict-bad-nonce": ("/another-account", BAD_NONCE),
            "roll-same-conflict-bad-nonce": ("/account-id", BAD_NONCE),
            "roll-conflict-dup-type": ("/another-account", DUPLICATE_TYPE_BAD_NONCE),
            "roll-same-conflict-dup-type": ("/account-id", DUPLICATE_TYPE_BAD_NONCE),
            # One non-badNonce string type, or no JSON object at all, leaves
            # the Location to decide; a type that is not a string does not.
            "roll-conflict-type-single": ("/another-account", KEY_CHANGE_MALFORMED),
            "roll-same-conflict-type-single": ("/account-id", KEY_CHANGE_MALFORMED),
            "roll-conflict-type-number": ("/another-account", {"type": 1}),
            "roll-conflict-not-json": ("/another-account", b"{"),
        }.get(ca.scenario)
        if conflict_problem is not None:
            # RFC 8555 s6.5 sends badNonce with 400. A nonconforming 409
            # reporting it, or a problem whose type is duplicated or not a
            # string, is ambiguous whichever account its Location names.
            location, problem = conflict_problem
            if ca.scenario == "roll-same-conflict-type-single":
                ca.account = candidate
            self.reply(409, problem, location=location)
            return
        if ca.scenario == "roll-conflict-other-origin":
            # Another origin cannot name an account of this CA, even when
            # the CA has not applied the change.
            other = f"https://localhost:{ca.server_port}/another-account"
            self.reply(409, {}, headers=(("Location", other),))
            return
        if (
            ca.scenario
            in {
                "roll-error",
                "roll-retry",
                "roll-recovery-start-error",
                "roll-replay-sync-error",
                "roll-replay-equivalent",
                "roll-replay-conflict",
                "roll-off-unresolved",
                *KEY_CHANGE_REPLAY_REJECTIONS,
            }
            and len(ca.changes) == 1
        ):
            if ca.scenario == "roll-recovery-start-error":
                (ca.path / "fail-next-ca-connect").touch()
            self.reply(503, {})
            return

        if ca.scenario in {
            "roll-late",
            "roll-rebind",
            "roll-rebind-unapplied",
            "roll-pending-other",
        }:
            # The client connection goes away before commit. The test only
            # lets the CA commit after answering both recovery probes. In the
            # rebind scenarios the old key now names another account, and
            # only roll-rebind applied the change. roll-pending-other applies
            # it, and the pending key then names another account.
            if ca.scenario in {"roll-rebind", "roll-pending-other"}:
                ca.account = candidate
            if ca.scenario in {"roll-rebind", "roll-rebind-unapplied"}:
                ca.rebound = True
            self.close_connection = True
            return

        ca.account = candidate
        if ca.scenario in KEY_CHANGE_APPLIED_UNCERTAIN:
            self.reply(*KEY_CHANGE_APPLIED_UNCERTAIN[ca.scenario])
            return
        if ca.scenario in {
            "roll-old-alg-dropped",
            "roll-pending-equivalent",
            "roll-pending-kid-dot-segment",
        }:
            self.reply(503, {})
            return
        if ca.scenario == "roll-crash":
            ca.applied.set()
            assert ca.killed.wait(timeout=8), "nginx was not killed before promotion"
            return

        if ca.scenario == "roll-same-conflict":
            self.reply(409, {}, location="/account-id")
            return
        if ca.scenario == "roll-conflict-equivalent":
            # The account URL with an escaped unreserved character.
            self.reply(409, {}, location="/%61ccount-id")
            return
        if ca.scenario in {"roll-conflict-dot-segment", "roll-conflict-bad-escape"}:
            # Spellings that same_resource cannot compare: a dot segment
            # (one dot escaped) and an invalid percent escape.
            location = {
                "roll-conflict-dot-segment": "/x/%2E./account-id",
                "roll-conflict-bad-escape": "/account-id%ZZ",
            }[ca.scenario]
            self.reply(409, {}, location=location)
            return
        if ca.scenario == "roll-conflict-kid-dot-segment":
            # The stored account URL has a dot segment, so the 409 naming
            # the account in its normalized spelling cannot be compared.
            self.reply(409, {}, location="/account-id")
            return
        if ca.scenario == "roll-duplicate-location":
            headers = (("Location", ca.base + "/account-id"),)
        else:
            headers = ()
        location = {
            "roll-no-location": None,
            "roll-wrong-location": "/another-account",
        }.get(ca.scenario, "/account-id")
        self.reply(200, {"status": "valid"}, location=location, headers=headers)

    def do_POST(self):
        ca = self.server
        if self.path == "/new-order":
            # Count before any check below can raise, so a refused order
            # still shows up; ca.orders holds only accepted ones.
            ca.order_attempts += 1
        if self.path.startswith("/key-change"):
            # Counted before signed() can refuse it; ca.changes holds only
            # verified payloads.
            ca.key_change_attempts += 1
        self.verified = None
        payload, nonce = self.signed()
        if self.path == "/account":
            ca.probe_nonces.append(nonce)
            self.account_lookup(payload)
        elif self.path == ca.key_change_target:
            self.key_change(payload, nonce)
        else:
            # Orders may authenticate only after the key they use is durable.
            assert not ca.key_file.with_name("account.key.next").exists()
            if self.path.startswith("/challenge/"):
                index = int(self.path.rsplit("/", 1)[1])
                token = f"token-{index}"
                served = fetch_key_authorization(
                    ca.path, token, ca.orders[index]["name"]
                )
                assert served == f"{token}.{jwk_thumbprint(ca.account[1])}"
                ca.key_authorizations.append(served)
            Handler.do_POST(self)


class RolloverCA(MldsaCA):
    def __init__(self, path, scenario, cert, key, names):
        super().__init__(path, scenario, cert, key, names)
        self.RequestHandlerClass = RolloverHandler
        self.changes = []
        self.order_attempts = 0
        self.key_change_attempts = 0
        self.applied_spki = None
        self.key_change_target = (
            # A valid escape keeps rollover on; the JWS url keeps its bytes.
            "/key-change?roll=%31"
            if scenario == "roll-key-change-query"
            else "/key-change"
        )
        self.nonce_gets = []
        self.probe_nonces = []
        self.pending_account = None
        self.rebound = False
        self.applied = threading.Event()
        self.killed = threading.Event()
        if scenario == "roll-long-kid":
            # The pending marker would exceed the 64 KiB key file limit.
            self.account_path = "/account-id/" + "k" * 65536
            self.jws_limit = 1 << 20
        elif scenario in {
            "roll-conflict-kid-dot-segment",
            "roll-pending-kid-dot-segment",
        }:
            # newAccount and every lookup name the account with a dot segment.
            self.account_path = "/x/../account-id"


def drain_ca(ca):
    """Wait until the CA has handled every connection nginx opened."""
    # Two idle polls after the caller stopped nginx: the CA thread was then
    # waiting with nothing queued, and nothing new can arrive.
    idle = ca.idle
    deadline = time.monotonic() + 10
    while ca.idle < idle + 2:
        assert time.monotonic() < deadline, "loopback CA did not drain"
        time.sleep(0.05)


TEARDOWN_ERRORS = {
    "[Errno 32] Broken pipe",
    "[Errno 104] Connection reset by peer",
    # An HTTP-01 fetch connecting after nginx removed http.sock on exit.
    # A missing file names its path, so a removed key still fails.
    "[Errno 2] No such file or directory",
}


def assert_teardown_failures(ca):
    """Allow only transport errors from stopping nginx, then clear them."""
    # Call after drain_ca(): a CA handler that refused a late request, for
    # example one signed() rejected, must still fail the scenario.
    assert all(failure in TEARDOWN_ERRORS for failure in ca.failures), ca.failures
    ca.failures.clear()


def stop_nginx_checked(proc, ca):
    """Stop nginx between phases: strict before, teardown-tolerant after."""
    # A CA handler may fail on a request that nginx abandons while stopping;
    # that is the stop boundary. A failure recorded before it still fails.
    assert not ca.failures, ca.failures
    stop_nginx(proc)
    drain_ca(ca)
    assert_teardown_failures(ca)


def assert_orders_held(ca, proc=None, key_changes=None):
    """Assert that no /new-order reached the CA while orders were held."""
    # With proc, the phase ends in teardown: stop nginx and drain the CA
    # first, so a late order cannot arrive after the check.
    if proc is not None:
        stop_nginx(proc)
        drain_ca(ca)
        assert_teardown_failures(ca)
    assert ca.order_attempts == 0, (
        f"{ca.order_attempts} order attempt(s) while orders were held"
    )
    assert not ca.orders, "an order was accepted while orders were held"
    if key_changes is not None:
        # Every /key-change POST, also one signed() refused: a phase that
        # forbids more keyChange traffic must not send even an invalid one.
        assert ca.key_change_attempts == key_changes, (
            f"{ca.key_change_attempts} keyChange attempt(s), expected {key_changes}"
        )


def rollover_config(path, cert, ca, other=None):
    scenario = ca.scenario
    directory = "other-directory" if scenario == "roll-other-ca" else "directory"
    profile = (
        f"autocert_pqc_profile {ca.base}/{directory} {PQ} ML-DSA-65;"
        if scenario != "roll-no-profile"
        else ""
    )
    rollover = {
        "roll-default": "",
        "roll-off": "autocert_pqc_account_rollover off;",
        "roll-stage-restart": "autocert_pqc_account_rollover off;",
        "roll-stage-cleanup-error": "autocert_pqc_account_rollover off;",
    }.get(scenario, "autocert_pqc_account_rollover on;")
    mixed = (
        f"""
    server {{
        listen unix:{path}/nginx.sock ssl;
        listen unix:{path}/http.sock;
        server_name {OTHER};
        autocert on;
        autocert_pqc off;
    }}
"""
        if scenario == "roll-mixed"
        else ""
    )
    separate = (
        f"""
    server {{
        listen unix:{path}/nginx.sock ssl;
        listen unix:{other.path}/http.sock;
        server_name {OTHER};
        autocert on;
        autocert_ca {other.base}/directory;
        autocert_ca_trusted_certificate {cert};
        autocert_ca_issuance_certificate {cert};
    }}
"""
        if other
        else ""
    )
    eab = (
        f'autocert_eab_kid "{EAB_KID}"; autocert_eab_hmac_key "{b64url(ca.eab_key)}";'
        if scenario == "roll-eab"
        else ""
    )
    mode = "autocert_pqc require;" if scenario == "roll-require" else ""
    config = path / "nginx.conf"
    config.write_text(
        f"""
daemon off;
master_process off;
pid {path}/nginx.pid;
error_log {path}/error.log debug;
env RECOVERY_CONNECT_TRIGGER;
env RECOVERY_STAT_TRIGGER;
env AUTOCERT_TEST_ROLLOVER;
env AUTOCERT_TEST_BOOTSTRAP_COMPLETED;
events {{ worker_connections 64; }}
http {{
    autocert_ca {ca.base}/directory;
    autocert_ca_trusted_certificate {cert};
    autocert_ca_issuance_certificate {cert};
    autocert_store_path {path}/store;
    autocert_profile {CLASSIC};
    {profile}
    {rollover}
    {eab}
    server {{
        listen unix:{path}/nginx.sock ssl;
        listen unix:{path}/http.sock;
        server_name {NAME};
        autocert on;
        {mode}
    }}
    {mixed}
    {separate}
}}
""",
        encoding="ascii",
    )
    return config


# The old change stays uncertain until a restart or the 30 s retry settles it.
ROLLOVER_UNCERTAIN = {
    "roll-late",
    "roll-error",
    "roll-retry",
    "roll-nonce-limit",
    "roll-replay-equivalent",
}


class RolloverRun:
    """State of one rollover scenario, shared by its phases."""

    def __init__(self, cleanup, ca, path, scenario):
        self.cleanup = cleanup
        self.ca = ca
        self.path = path
        self.scenario = scenario
        self.log = path / "error.log"
        self.alg = {
            "roll-p256": "ES256",
            "roll-marker-both-mldsa": "ML-DSA-65",
        }.get(scenario, "ES384")
        self.cert = self.args = self.env = self.fault = None
        self.planted_pending = self.proc = self.first_proc = None
        self.pending = self.stage = self.trigger = self.other = None
        self.gate = path / "keygen-gate"

    def start(self):
        self.proc = subprocess.Popen(self.args, env=self.env, stdout=subprocess.DEVNULL)
        self.cleanup.callback(stop_nginx, self.proc)
        return self.proc


def plant_rollover_state(case):
    """Plant the account key, pending key, marker and stage the scenario needs."""
    ca = case.ca
    path = case.path
    scenario = case.scenario
    alg = case.alg
    ca.key_file = plant_account_key(path, ca, alg)
    ca.original_pem = ca.key_file.read_bytes()
    ca.original_spki = public_spki(ca.key_file)
    if scenario == "roll-fresh":
        ca.key_file.unlink()
        ca.original_spki = None
    pending = case.pending = ca.key_file.with_name("account.key.next")
    stage = case.stage = pending.with_name("account.key.next.tmp")
    marker_cases = ROLLOVER_MARKERS
    if scenario in marker_cases:
        key_alg = "ES384" if scenario == "roll-marker-classical" else "ML-DSA-65"
        plant_account_key(path, ca, key_alg, "account.key.next")
        marker = {
            "roll-marker-other": f"# nginx-autocert-keyChange 1 {ca.base}"
            "/another-account\n",
            "roll-marker-version": "# nginx-autocert-keyChange 2 invalid\n",
            "roll-marker-origin": "# nginx-autocert-keyChange 1 "
            "https://127.0.0.1:1/account-id\n",
            "roll-marker-unsafe": "# nginx-autocert-keyChange 1 "
            f'{ca.base}/account-"id\n',
            "roll-unmarked-old-alg": "",
        }.get(scenario, f"# nginx-autocert-keyChange 1 {ca.base}/account-id\n")
        pending.write_bytes(marker.encode() + pending.read_bytes())
        pending.chmod(0o600)
        case.planted_pending = pending.read_bytes()
        if scenario == "roll-marker-old-bad-key":
            ca.applied_spki = public_spki(pending)
    if scenario in {"roll-stage-restart", "roll-stage-cleanup-error"}:
        stage.write_bytes(b"incomplete pending key")
        stage.chmod(0o600)


def setup_rollover_env(case):
    """Build the fault hook and test seams of the scenario."""
    ca = case.ca
    path = case.path
    scenario = case.scenario
    pending = case.pending
    stage = case.stage
    gate = case.gate
    env = None
    fault = {
        "roll-create-error": [
            "-DFAIL_KEY_CREATE",
            "-DOPEN_FAULT_MODE=O_CREAT",
            '-DOPEN_FAULT_NAME="account.key.next.tmp"',
        ],
        "roll-dir-sync-error": ["-DFAIL_PENDING_SYNC"],
        "roll-parent-sync-error": ["-DFAIL_PARENT_SYNC"],
        "roll-publish-collision": ["-DFAIL_PUBLISH_COLLISION"],
        "roll-stat-error": ["-DFAIL_PENDING_FSTAT"],
        "roll-post-start-error": ["-DFAIL_NONCE_CONNECT"],
        "roll-hold-retry": ["-DFAIL_NONCE_CONNECT"],
        "roll-recovery-start-error": ["-DFAIL_NONCE_CONNECT"],
        "roll-parent-sync-interrupted": [
            "-DFAIL_PARENT_SYNC",
            "-DPARENT_SYNC_EINTR",
        ],
    }.get(scenario)
    if scenario in ROLLOVER_STAGE_FAULTS:
        fault = [
            "-DFAIL_STAGE",
            f"-DSTAGE_FAULT={ROLLOVER_STAGE_FAULTS[scenario][0]}",
        ]
    if fault is not None:
        env = recovery_fault_hook(path, pending.parent, 0, fault, ca.server_port)
        if scenario == "roll-post-start-error":
            env["RECOVERY_CONNECT_TRIGGER"] = str(pending)
        if scenario == "roll-hold-retry":
            # Refuses connects while both the link and the pending key exist.
            case.trigger = path / "refuse-key-change"
            case.trigger.symlink_to(pending)
            env["RECOVERY_CONNECT_TRIGGER"] = str(case.trigger)
        if scenario == "roll-stat-error" or scenario in ROLLOVER_STAGE_FAULTS:
            env["RECOVERY_STAT_TRIGGER"] = str(stage)
    test_rollover = {
        "roll-jwk-error": "jwk",
        "roll-post-unavailable": "post",
        "roll-hold-serves": "post",
        "roll-hold-other-ca": "post",
        "roll-pool-missing": "pool",
        "roll-keygen-error": "keygen",
        "roll-memory-error": "memory",
        "roll-conflict-compare-fault": "compare",
        "roll-reload": f"gate:{gate}",
    }.get(scenario)
    if test_rollover is not None:
        env = (os.environ if env is None else env) | {
            "AUTOCERT_TEST_ROLLOVER": test_rollover
        }
    if scenario in {
        "roll-marker-both-alg",
        "roll-marker-both-mldsa",
        "roll-pool-missing",
    }:
        env = (os.environ if env is None else env) | {
            "AUTOCERT_TEST_BOOTSTRAP_COMPLETED": "1"
        }
    case.env = env
    case.fault = fault


def check_rollover_config_refused(case):
    """nginx -t refuses the configuration of this scenario."""
    log = case.log
    scenario = case.scenario
    checked = subprocess.run(
        [*case.args, "-t"], capture_output=True, timeout=10, check=False
    )
    notes = checked.stderr.decode() + log.read_text()
    assert checked.returncode != 0 and ROLLOVER_CONFIG_ERRORS[scenario] in notes, notes
    print(f"PASS {scenario}: nginx configuration refused")


def check_no_mldsa(scenario, args, path, config):
    """nginx -t and a start both refuse a PQ setting without ML-DSA-65."""
    log = path / "error.log"
    preload = path / "hide-mldsa.so"
    source = Path(__file__).with_name("hide-mldsa.c")
    subprocess.run(
        ["cc", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", "-o", preload]
        + [source, "-ldl"],
        check=True,
        timeout=15,
    )
    env = os.environ | {
        "LD_PRELOAD": str(preload),
        "ASAN_OPTIONS": os.environ.get("ASAN_OPTIONS", "")
        + ":verify_asan_link_order=0",
    }

    def run(*extra):
        log.write_text("")
        done = subprocess.run(
            [*args, *extra], capture_output=True, timeout=10, check=False, env=env
        )
        return done.returncode, done.stderr.decode() + log.read_text()

    original = config.read_text()
    # Precondition: without the PQ settings the same server loads and reports
    # that ML-DSA-65 is missing.
    config.write_text(
        re.sub(r"autocert_pqc_(profile|account_rollover) [^;]*;", "", original)
    )
    status, notes = run("-t")
    assert status == 0 and "ML-DSA-65 not available" in notes, (
        "precondition not met: ML-DSA-65 is not hidden from this server "
        f"(a static libcrypto ignores LD_PRELOAD): {notes}"
    )
    directive = NO_MLDSA[scenario]
    if directive == "autocert_pqc_account_rollover":
        # An ML-DSA-44 profile is usable; the account key is still ML-DSA-65.
        assert " ML-DSA-65;" in original
        original = original.replace(" ML-DSA-65;", " ML-DSA-44;")
    config.write_text(original)
    for extra in (("-t",), ()):
        status, notes = run(*extra)
        refusal = f'"{directive}" needs ML-DSA-65, which '
        assert status != 0 and refusal in notes, notes
    print(f"PASS {scenario}: {directive} refused without ML-DSA-65")


def check_publish_collision(case):
    """An existing pending file blocks the bootstrap."""
    ca = case.ca
    log = case.log
    alg = case.alg
    pending = case.pending
    stage = case.stage
    proc = case.proc
    wait_for(
        lambda: "ACME account registration failed" in log.read_text(),
        proc,
        ca,
        log,
        "pending-file collision did not block the account bootstrap",
    )
    assert pending.read_bytes() == b"existing pending file"
    assert ca.key_file.read_bytes() == ca.original_pem
    assert not stage.exists()
    assert not ca.changes
    assert ca.account_posts == [(False, alg)]
    assert_orders_held(ca, proc, key_changes=0)
    print("PASS roll-publish-collision: existing pending name retained")


def wait_rollover_held(case):
    """Wait until the bootstrap pass ended without an account; return the log."""
    ca = case.ca
    log = case.log
    end = (
        "test bootstrap pass completed"
        if case.scenario == "roll-pool-missing"
        else "retrying bootstrap for the dead CA(s)"
    )

    def held():
        assert not ca.order_attempts, "an order started with the old account key"
        return end in log.read_text()

    wait_for(held, case.proc, ca, log, "the failed start did not hold the CA")
    return log.read_text()


def check_rollover_held(case):
    """A change that cannot start leaves the old key and holds the orders."""
    ca = case.ca
    scenario = case.scenario
    alg = case.alg
    stage = case.stage
    notes = wait_rollover_held(case)
    assert ROLLOVER_HELD[scenario] + "; orders for this CA wait" in notes, [
        line for line in notes.splitlines() if "autocert:" in line
    ][-14:]
    assert f"ACME account registration failed for {ca.base}/directory" in notes
    assert f'ACME account registered, kid "{ca.base}' not in notes
    if scenario == "roll-pool-missing":
        # Nothing starts the pool later: no retry is promised.
        assert "next attempt in" not in notes
        assert "retrying bootstrap" not in notes
    else:
        assert "next attempt in 30 s" in notes
    assert ca.key_file.read_bytes() == ca.original_pem
    assert not case.pending.exists(), "a key the CA never saw stayed pending"
    if scenario == "roll-stage-unlink-error":
        assert stage.is_file(), "the failed stage unlink removed the stage"
    else:
        assert not stage.exists(), "a failed pending key stage remained"
    check_held_cause(ca, scenario, notes)
    if scenario == "roll-hold-serves":
        chain = case.path / "store" / NAME / "fullchain.pem"
        classical_tls(case.path / "nginx.sock", ca, chain.read_bytes())
    if scenario == "roll-hold-other-ca":
        other = case.other
        wait_for(
            (case.path / "store" / OTHER / "fullchain.pem").is_file,
            case.proc,
            other,
            case.log,
            "the held CA kept the other CA waiting",
        )
        assert not (case.path / "store" / NAME / "fullchain.pem").exists()
    assert ca.account_posts == [(False, alg)], ca.account_posts
    assert ca.account[0] == alg, ca.account[0]
    assert not ca.changes
    assert_orders_held(ca, case.proc, key_changes=0)
    if case.other is not None:
        drain_ca(case.other)
        assert_teardown_failures(case.other)
    print(f"PASS {scenario}: old key kept, orders held")


def check_held_cause(ca, scenario, notes):
    """The log lines of the injected local failure itself."""
    if scenario == "roll-long-kid":
        assert "with its rollover marker exceeds 65536 bytes" in notes, (
            "the size-limit failure was not logged"
        )
    if scenario == "roll-post-start-error":
        check_refused_key_change(ca, notes)
    if scenario in ROLLOVER_STAGE_FAULTS:
        assert ROLLOVER_STAGE_FAULTS[scenario][1] in notes, scenario
    if scenario == "roll-stage-write-error":
        assert notes.count("fixture interrupted pending key stage write") == 1
        assert notes.count("fixture failed pending key stage write") == 1
    if scenario == "roll-dir-sync-error":
        assert "fsync pending account key directory failed" in notes
    if scenario == "roll-parent-sync-error":
        assert "open or sync key dir component failed" in notes
    if scenario == "roll-stat-error":
        assert "stat pending account key failed" in notes


def check_refused_key_change(ca, notes):
    """The first refused CA connect was the keyChange POST itself."""
    refused = notes.index("fixture refused account nonce connect")
    sent = re.findall(r'autocert: request \S+ "[^"]*"', notes[:refused])
    assert sent and sent[-1] == f'autocert: request POST "{ca.base}/key-change"', sent[
        -3:
    ]


def release_held_rollover(case):
    """End the fault of a held CA; the same process must try again."""
    ca = case.ca
    notes = wait_rollover_held(case)
    check_refused_key_change(ca, notes)
    assert KEY_CHANGE_NOT_STARTED + "sending the request failed" in notes
    assert not case.pending.exists()
    assert ca.key_file.read_bytes() == ca.original_pem
    assert ca.account_posts == [(False, case.alg)], ca.account_posts
    assert_orders_held(ca, key_changes=0)
    case.trigger.unlink()


def issue_before_hold(case):
    """Issue a certificate with rollover off, then set up the start with it on."""
    ca = case.ca
    config = case.path / "nginx.conf"
    text = config.read_text()
    switch = "autocert_pqc_account_rollover on;"
    assert switch in text
    config.write_text(text.replace(switch, "autocert_pqc_account_rollover off;"))
    case.start()
    wait_for(
        (case.path / "store" / NAME / "fullchain.pem").is_file,
        case.proc,
        ca,
        case.log,
        "no certificate before the rollover",
    )
    stop_nginx_checked(case.proc, ca)
    # A second name without a certificate: a CA that is not held gets its order.
    single = f"server_name {NAME};"
    assert text.count(single) == 1
    config.write_text(text.replace(single, f"server_name {NAME} {OTHER};"))
    ca.names = (NAME, OTHER)
    ca.account_posts.clear()
    ca.orders.clear()
    ca.order_attempts = 0
    case.log.write_text("")


def check_marker_old_bad_key(case):
    """The CA refuses the old key of a marked rollover."""
    ca = case.ca
    path = case.path
    log = case.log
    scenario = case.scenario
    alg = case.alg
    pending = case.pending
    proc = case.proc
    # The old key's badPublicKey selects the pending-key probe,
    # whose 200 confirms the original account: the pending key is
    # promoted, and only then does the old key go.
    chain = path / "store" / NAME / "fullchain.pem"
    wait_for(
        chain.is_file,
        proc,
        ca,
        log,
        "the confirmed pending key did not release orders",
    )
    notes = log.read_text()
    assert "account key recovery failed" not in notes
    assert not pending.exists()
    assert ca.account[0] == "ML-DSA-65", ca.account[0]
    assert public_spki(ca.key_file) == ca.applied_spki == ca.account[2]
    assert ca.key_authorizations, "no verified HTTP-01 key authorization"
    assert ca.account_posts[:2] == [(True, alg), (True, "ML-DSA-65")], ca.account_posts
    assert not ca.changes
    assert not ca.failures, ca.failures
    # A challenge may still be validating when nginx stops.
    stop_nginx(proc)
    drain_ca(ca)
    assert_teardown_failures(ca)
    assert ca.key_change_attempts == 0, ca.key_change_attempts
    print(f"PASS {scenario}: old key badPublicKey, pending key confirmed")


def check_marker(case):
    """A planted marker or pending key that must be retained."""
    ca = case.ca
    log = case.log
    scenario = case.scenario
    alg = case.alg
    pending = case.pending
    planted_pending = case.planted_pending
    proc = case.proc
    # The old key names /account-id, not the marker's URL, so it
    # cannot prove the change unapplied: the pending key is probed.
    marker = (
        "pending account rollover unresolved"
        if scenario == "roll-marker-other"
        else "account key recovery failed"
        if scenario
        in {
            "roll-unmarked-old-alg",
            "roll-marker-both-alg",
            "roll-marker-both-mldsa",
            "roll-marker-both-bad-key",
        }
        else "marked pending key is not ML-DSA-65"
        if scenario == "roll-marker-classical"
        else "invalid pending account rollover marker"
    )
    wait_for(lambda: marker in log.read_text(), proc, ca, log, marker)
    assert pending.read_bytes() == planted_pending
    assert ca.key_file.read_bytes() == ca.original_pem
    assert not ca.order_attempts and not ca.changes
    expected_posts = (
        [(True, alg), (True, "ML-DSA-65")]
        if scenario
        in {
            "roll-marker-other",
            "roll-marker-both-alg",
            "roll-marker-both-bad-key",
        }
        # A marked pending key is always ML-DSA-65, so a CA that refuses
        # an old ML-DSA-65 key refuses the pending one too.
        else [(True, alg)]
        if scenario in {"roll-unmarked-old-alg", "roll-marker-both-mldsa"}
        else []
    )
    assert ca.account_posts == expected_posts, ca.account_posts
    rebind = "the old account key names another ACME account URL"
    assert (rebind in log.read_text()) == (scenario == "roll-marker-other")
    assert "neither account key exists" not in log.read_text()
    if scenario in {"roll-marker-both-alg", "roll-marker-both-mldsa"}:
        # The refusal of ML-DSA-65 ends the CA for
        # this worker: the bootstrap pass ends without a retry.
        done = "autocert: test bootstrap pass completed"
        wait_for(lambda: done in log.read_text(), proc, ca, log, done)
        notes = log.read_text()
        assert "account key recovery failed, status 400" in notes
        assert "retrying bootstrap for the dead CA(s)" not in notes, (
            "a CA that rejects both key algorithms was retried"
        )
        assert ca.account_posts == expected_posts, ca.account_posts
        assert pending.read_bytes() == planted_pending
    if scenario == "roll-marker-both-bad-key":
        # The pending key is refused too: no probe confirmed either
        # key, so both files stay.
        notes = log.read_text()
        assert "account key recovery failed, status 400" in notes
        assert "pending account rollover unresolved" not in notes
    assert_orders_held(ca, proc, key_changes=0)
    print(f"PASS {scenario}: original account and pending key retained")


def crash_and_restart(case):
    """Kill nginx after the CA applied the keyChange, then restart."""
    ca = case.ca
    path = case.path
    log = case.log
    pending = case.pending
    proc = case.proc
    try:
        wait_for(ca.applied.is_set, proc, ca, log, "CA did not apply keyChange")
        assert not ca.order_attempts and pending.exists()
        assert ca.key_file.read_bytes() == ca.original_pem
        proc.kill()
        proc.wait(timeout=5)
    finally:
        ca.killed.set()
    drain_ca(ca)
    assert_orders_held(ca, key_changes=1)
    for sock in path.glob("*.sock"):
        assert stat.S_ISSOCK(sock.lstat().st_mode)
        sock.unlink()
    proc = case.start()


def check_reload(case):
    """A reload retires the account while its keygen is held."""
    ca = case.ca
    path = case.path
    log = case.log
    scenario = case.scenario
    alg = case.alg
    pending = case.pending
    stage = case.stage
    gate = case.gate
    proc = case.proc
    # Retire the account while its keygen thread is held; the late
    # key is then released. A master_process-off reload cannot open
    # outbound connections, so the new cycle sends no ACME traffic.
    # nginx never starts the new cycle's thread pools and would crash
    # at exit destroying one, so the module must not add the default
    # pool for the PQC profile and rollover that stay configured.
    started = gate.with_name("keygen-gate.started")
    wait_for(started.exists, proc, ca, log, "keygen did not reach its gate")
    config = (path / "nginx.conf").read_text()
    assert "autocert_pqc_profile " in config
    assert "autocert_pqc_account_rollover on;" in config
    proc.send_signal(signal.SIGHUP)
    # The driver logs this after the reload freed the old account,
    # which detaches it from the keygen task.
    rearmed = "re-arming driver against new cycle"
    wait_for(
        lambda: rearmed in log.read_text(),
        proc,
        ca,
        log,
        "the reload did not retire the old account",
    )
    assert "turned off background key generation" in log.read_text()
    gate.touch()
    wait_for(
        lambda: "released rollover key of a retired account" in log.read_text(),
        proc,
        ca,
        log,
        "the retired account's late key was not released",
    )
    assert proc.poll() is None, "nginx exited after the late key release"
    assert not pending.exists() and not stage.exists()
    assert ca.key_file.read_bytes() == ca.original_pem
    assert ca.changes == [], ca.changes
    assert ca.account_posts == [(False, alg)], ca.account_posts
    assert not ca.failures, ca.failures
    stop_nginx(proc)
    assert proc.returncode == 0, proc.returncode
    drain_ca(ca)
    assert_orders_held(ca, key_changes=0)
    print(f"PASS {scenario}: retired account's late rollover key released")


def check_pending_other(case):
    """The pending key's 200 cannot promote it."""
    ca = case.ca
    log = case.log
    scenario = case.scenario
    alg = case.alg
    pending = case.pending
    proc = case.proc
    # A pending-key 200 naming another account URL, or a spelling
    # of the account URL that cannot be compared, cannot promote
    # that key, so recovery fails and both keys stay.
    failed = "account key recovery failed, status 200"
    wait_for(lambda: failed in log.read_text(), proc, ca, log, failed)
    notes = log.read_text()
    assert "the old account key names another ACME account URL" not in notes
    assert pending.is_file() and ca.key_file.read_bytes() == ca.original_pem
    assert public_spki(pending) == ca.pending_account[2]
    assert len(ca.changes) == 1, len(ca.changes)
    assert ca.account[0] == "ML-DSA-65", ca.account[0]
    assert ca.account_posts == [
        (False, alg),
        (True, alg),
        (True, "ML-DSA-65"),
    ], ca.account_posts
    assert_orders_held(ca, proc, key_changes=1)
    print(f"PASS {scenario}: pending key naming another account kept both")


def check_replay_conflict(case):
    """A replayed keyChange is answered with a conflict."""
    ca = case.ca
    log = case.log
    scenario = case.scenario
    alg = case.alg
    pending = case.pending
    proc = case.proc
    # A replayed change answered with a conflict cannot settle the
    # first submission, and the pending key names another account:
    # both keys stay, at 0600, and the bootstrap backs off.
    failed = "account key recovery failed, status 200"
    wait_for(lambda: failed in log.read_text(), proc, ca, log, failed)
    assert_orders_held(ca, proc, key_changes=1)
    proc = case.start()
    wait_for(
        lambda: (
            len(ca.changes) == 2
            and log.read_text().count(failed) >= 2
            and log.read_text().count("next attempt in") >= 2
        ),
        proc,
        ca,
        log,
        "the conflicting replay did not fail recovery",
    )
    notes = log.read_text()
    assert "keyChange conflict names another ACME account" in notes
    assert "keyChange outcome is uncertain, status 409" in notes
    assert len(ca.changes) == 2, len(ca.changes)
    assert pending.is_file() and ca.key_file.read_bytes() == ca.original_pem
    assert public_spki(pending) == ca.pending_account[2]
    assert stat.S_IMODE(pending.stat().st_mode) == 0o600
    assert stat.S_IMODE(ca.key_file.stat().st_mode) == 0o600
    assert ca.account[0] == alg, ca.account[0]
    pair = [(True, alg), (True, "ML-DSA-65")]
    assert ca.account_posts[:6] == [(False, alg), *pair, (True, alg), *pair], (
        ca.account_posts
    )
    assert_orders_held(ca, proc, key_changes=2)
    print(f"PASS {scenario}: conflicting replay kept both keys")


def check_replay_sync_error(case):
    """The replay waits for the pending key's directory flush."""
    ca = case.ca
    path = case.path
    log = case.log
    scenario = case.scenario
    alg = case.alg
    pending = case.pending
    proc = case.proc
    # A crash after publishing .next may leave its name unflushed.
    # The restarted replay must flush the directory before it can
    # send the pending key to the CA, or keep both keys.
    assert_orders_held(ca, proc, key_changes=1)
    case.env = recovery_fault_hook(
        path, pending.parent, 0, ["-DFAIL_PENDING_SYNC"], ca.server_port
    )
    proc = case.start()
    replay = "fsync pending account key directory before replay failed"
    wait_for(
        lambda: replay in log.read_text() or len(ca.changes) > 1,
        proc,
        ca,
        log,
        "the replay did not report its failed directory flush",
    )
    assert len(ca.changes) == 1, "replay sent an unflushed pending key"
    wait_for(
        lambda: log.read_text().count("pending account rollover unresolved") >= 2,
        proc,
        ca,
        log,
        "the declined replay did not leave recovery unresolved",
    )
    assert len(ca.changes) == 1, "replay sent an unflushed pending key"
    assert pending.is_file() and ca.key_file.read_bytes() == ca.original_pem
    assert public_spki(pending) == ca.pending_account[2]
    assert ca.account[0] == alg, ca.account[0]
    pair = [(True, alg), (True, "ML-DSA-65")]
    assert ca.account_posts == [(False, alg), *pair, *pair], ca.account_posts
    assert_orders_held(ca, proc, key_changes=1)
    print(f"PASS {scenario}: unflushed pending key kept, 1 keyChange")


def check_incomparable_conflict(case):
    """A 409 that cannot show another account keeps both keys."""
    ca = case.ca
    log = case.log
    scenario = case.scenario
    alg = case.alg
    proc = case.proc
    # A 409 Location with a fragment or a byte outside the URI
    # grammar, or on another origin, or a comparison that
    # failed, cannot show another account, so it must not
    # discard the pending key. A 409 reporting badNonce, or an
    # ambiguous problem type, neither discards nor promotes it,
    # whichever account it names.
    notes = log.read_text()
    assert "keyChange outcome is uncertain, status 409" in notes
    assert "keyChange conflict names another ACME account" not in notes
    assert len(ca.changes) == 1, len(ca.changes)
    assert ca.account[0] == alg, ca.account[0]
    assert ca.account_posts == [
        (False, alg),
        (True, alg),
        (True, "ML-DSA-65"),
    ], ca.account_posts
    assert_orders_held(ca, proc, key_changes=1)
    print(f"PASS {scenario}: incomparable 409 Location kept both keys")


def check_rebind_unapplied(case):
    """The old key names another account; nothing was applied."""
    ca = case.ca
    log = case.log
    scenario = case.scenario
    alg = case.alg
    pending = case.pending
    proc = case.proc
    # The old key names another account and the CA never
    # applied the change: the pending key is probed, never
    # replayed under the other account, and both keys stay.
    rebind = "the old account key names another ACME account URL"
    assert_orders_held(ca, proc, key_changes=1)
    proc = case.start()
    wait_for(
        lambda: log.read_text().count("pending account rollover unresolved") >= 2,
        proc,
        ca,
        log,
        "the restarted recovery did not stay unresolved",
    )
    notes = log.read_text()
    assert notes.count(rebind) == 2, notes.count(rebind)
    # The old key's 200 no longer fails recovery; each attempt
    # ends on the pending key's accountDoesNotExist (status 400).
    assert "account key recovery failed, status 200" not in notes
    assert len(ca.changes) == 1, "replayed keyChange for another account"
    assert pending.is_file() and ca.key_file.read_bytes() == ca.original_pem
    assert public_spki(pending) == ca.pending_account[2]
    assert ca.account[0] == alg, ca.account[0]
    pair = [(True, alg), (True, "ML-DSA-65")]
    assert ca.account_posts == [(False, alg), *pair, *pair], ca.account_posts
    assert_orders_held(ca, proc, key_changes=1)
    print(f"PASS {scenario}: pending key probed, not replayed, both kept")


def check_unproven_problem(case):
    """A reply that proves no refusal keeps both keys."""
    ca = case.ca
    log = case.log
    scenario = case.scenario
    alg = case.alg
    proc = case.proc
    # A reply without one usable problem type, or a 408, does
    # not prove a refusal, so both keys stay.
    notes = log.read_text()
    status = KEY_CHANGE_UNCERTAIN_PROBLEMS[scenario][0]
    assert f"keyChange outcome is uncertain, status {status}" in notes
    assert "keyChange rejected" not in notes
    if scenario == "roll-problem-json-media-type":
        refused = "keyChange error response is not application/problem+json"
        assert refused in notes
    assert len(ca.changes) == 1, len(ca.changes)
    assert ca.account[0] == alg, ca.account[0]
    assert ca.account_posts == [
        (False, alg),
        (True, alg),
        (True, "ML-DSA-65"),
    ], ca.account_posts
    assert_orders_held(ca, proc, key_changes=1)
    print(f"PASS {scenario}: unproven problem kept both keys")


def check_replay_rejected(case):
    """A rejected replay keeps both keys."""
    ca = case.ca
    log = case.log
    scenario = case.scenario
    alg = case.alg
    pending = case.pending
    proc = case.proc
    # A rejected replay cannot settle the first, uncertain
    # submission, so both keys stay and orders keep waiting.
    assert_orders_held(ca, proc, key_changes=1)
    proc = case.start()
    wait_for(
        lambda: (
            len(ca.changes) == 2
            and log.read_text().count("pending account rollover unresolved") >= 2
        ),
        proc,
        ca,
        log,
        "the rejected replay did not leave recovery unresolved",
    )
    notes = log.read_text()
    assert KEY_CHANGE_REJECTION_LOGS[scenario] in notes
    assert notes.count("keyChange outcome is uncertain") == 2
    assert len(ca.changes) == 2, len(ca.changes)
    assert pending.is_file() and ca.key_file.read_bytes() == ca.original_pem
    assert public_spki(pending) == ca.pending_account[2]
    assert ca.account[0] == alg, ca.account[0]
    pair = [(True, alg), (True, "ML-DSA-65")]
    assert ca.account_posts == [(False, alg), *pair, (True, alg), *pair], (
        ca.account_posts
    )
    assert_orders_held(ca, proc, key_changes=2)
    print(f"PASS {scenario}: rejected replay kept both keys")


def check_off_unresolved(case):
    """Recovery with the directive off sends no replay."""
    ca = case.ca
    path = case.path
    log = case.log
    scenario = case.scenario
    alg = case.alg
    pending = case.pending
    proc = case.proc
    # The first change failed without applying. With the
    # directive off, recovery still probes both keys and holds
    # orders, but sends no keyChange and no replay.
    assert_orders_held(ca, proc, key_changes=1)
    config = path / "nginx.conf"
    config.write_text(
        config.read_text().replace(
            "autocert_pqc_account_rollover on;",
            "autocert_pqc_account_rollover off;",
        )
    )
    proc = case.start()
    wait_for(
        lambda: log.read_text().count("pending account rollover unresolved") >= 2,
        proc,
        ca,
        log,
        "the directive-off restart did not keep recovery unresolved",
    )
    assert_orders_held(ca, proc, key_changes=1)
    notes = log.read_text()
    assert notes.count("keyChange outcome is uncertain") == 1
    assert len(ca.changes) == 1, "keyChange or replay with rollover off"
    assert pending.is_file() and ca.key_file.read_bytes() == ca.original_pem
    assert public_spki(pending) == ca.pending_account[2]
    assert ca.account[0] == alg, ca.account[0]
    pair = [(True, alg), (True, "ML-DSA-65")]
    assert ca.account_posts == [(False, alg), *pair, *pair], ca.account_posts
    print(f"PASS {scenario}: directive off kept both keys, no replay")


def restart_after_uncertain(case):
    """Restart, or wait in process, after an unresolved rollover."""
    ca = case.ca
    path = case.path
    scenario = case.scenario
    alg = case.alg
    proc = case.proc
    if scenario != "roll-retry":
        assert_orders_held(ca, proc)
    if scenario == "roll-recovery-start-error":
        (path / "fail-next-ca-connect").unlink()
    if scenario == "roll-late":
        # Both probes ran with the old account state. The original
        # change now takes effect, even though its connection closed.
        assert ca.account_posts == [
            (False, alg),
            (True, alg),
            (True, "ML-DSA-65"),
        ]
        ca.account = ca.pending_account
    if scenario == "roll-late":
        config = path / "nginx.conf"
        config.write_text(
            config.read_text().replace(
                "autocert_pqc_account_rollover on;",
                "autocert_pqc_account_rollover off;",
            )
        )
    if scenario != "roll-retry":
        proc = case.start()


def check_unresolved_rollover(case):
    """The pending key is preserved and orders wait. True ends the scenario."""
    ca = case.ca
    log = case.log
    scenario = case.scenario
    pending = case.pending
    proc = case.proc
    marker = (
        "ACME account registration failed"
        if scenario == "roll-recovery-start-error"
        else "pending account rollover unresolved"
    )
    wait_for(
        lambda: marker in log.read_text(),
        proc,
        ca,
        log,
        "uncertain rollover did not preserve the pending key",
    )
    assert pending.is_file() and ca.key_file.read_bytes() == ca.original_pem
    assert public_spki(pending) == ca.pending_account[2]
    assert not ca.order_attempts, "orders ran while the pending key remained unresolved"
    if scenario == "roll-replay-sync-error":
        check_replay_sync_error(case)
        return True
    if scenario in {
        "roll-conflict-fragment",
        "roll-conflict-invalid-byte",
        "roll-conflict-compare-fault",
        "roll-conflict-type-empty",
        "roll-conflict-bad-nonce",
        "roll-same-conflict-bad-nonce",
        "roll-conflict-dup-type",
        "roll-same-conflict-dup-type",
        "roll-conflict-type-number",
        "roll-conflict-other-origin",
    }:
        check_incomparable_conflict(case)
        return True
    if scenario == "roll-rebind-unapplied":
        check_rebind_unapplied(case)
        return True
    if scenario in KEY_CHANGE_UNCERTAIN_PROBLEMS:
        check_unproven_problem(case)
        return True
    if scenario in KEY_CHANGE_REPLAY_REJECTIONS:
        check_replay_rejected(case)
        return True
    if scenario == "roll-off-unresolved":
        check_off_unresolved(case)
        return True
    restart_after_uncertain(case)
    return False


def wait_rollover_published(case):
    """Wait for every certificate after the rollover."""
    ca = case.ca
    path = case.path
    log = case.log
    scenario = case.scenario
    proc = case.proc
    first_proc = case.first_proc
    # roll-mixed also manages the autocert_pqc off server.
    for name in ca.names:
        chain = path / "store" / name / "fullchain.pem"
        wait_for(
            chain.is_file,
            proc,
            ca,
            log,
            f"rollover bootstrap did not publish the {name} certificate",
            # The in-process retry waits for the 30 s bootstrap kick.
            timeout=45 if scenario in {"roll-retry", "roll-hold-retry"} else 14,
        )
    if scenario in {"roll-retry", "roll-hold-retry"}:
        assert proc is first_proc and proc.poll() is None, "nginx restarted"
        assert "retrying bootstrap for the dead CA(s)" in log.read_text()


def check_rollover_account(case, expected):
    """Check the key files and keyChange count; return that count."""
    ca = case.ca
    scenario = case.scenario
    alg = case.alg
    pending = case.pending
    stage = case.stage
    assert ca.account[0] == expected, (
        f"keyChange did not make {expected} the active account"
    )
    assert not pending.exists()
    if scenario == "roll-stage-restart":
        assert not stage.exists(), "unpublished key stage survived bootstrap"
    if scenario == "roll-stage-cleanup-error":
        assert stage.read_bytes() == b"incomplete pending key"
    assert public_spki(ca.key_file) == ca.account[2]
    assert ca.key_authorizations, "no verified HTTP-01 key authorization"
    changes = 0 if scenario in ROLLOVER_DISABLED or scenario == "roll-no-threads" else 1
    if scenario in {
        "roll-bad-nonce",
        "roll-error",
        "roll-retry",
        "roll-recovery-start-error",
        "roll-replay-equivalent",
    }:
        changes = 2
    if scenario == "roll-nonce-limit":
        changes = 3
    assert len(ca.changes) == changes, [nonce for _, nonce in ca.changes]
    assert ca.key_change_attempts == changes, ca.key_change_attempts
    if expected == alg:
        assert ca.key_file.read_bytes() == ca.original_pem
    return changes


def check_rollover_outcome_log(case, notes):
    """Log lines that show how the keyChange reply was judged."""
    scenario = case.scenario
    proc = case.proc
    first_proc = case.first_proc
    if scenario == "roll-unsupported":
        assert "badSignatureAlgorithm, CA algorithms: ES256 ES384\n" in notes
    if scenario in KEY_CHANGE_REJECTIONS:
        assert KEY_CHANGE_REJECTION_LOGS[scenario] in notes
        assert "keyChange outcome is uncertain" not in notes
    if scenario in {
        "roll-conflict",
        "roll-conflict-type-single",
        "roll-conflict-not-json",
    }:
        assert "keyChange conflict names another ACME account" in notes
        assert "keyChange outcome is uncertain" not in notes
    if scenario == "roll-same-conflict-type-single":
        assert "keyChange outcome is uncertain" not in notes
    if scenario in {
        "roll-conflict-equivalent",
        "roll-conflict-dot-segment",
        "roll-conflict-bad-escape",
        "roll-conflict-kid-dot-segment",
    }:
        assert "keyChange outcome is uncertain, status 409" in notes
        assert "keyChange conflict names another ACME account" not in notes
    if scenario in KEY_CHANGE_APPLIED_UNCERTAIN:
        # Retrying would replace the uncertain reply to the applied
        # change with the CA's answer to a stale old-key request.
        status = KEY_CHANGE_APPLIED_UNCERTAIN[scenario][0]
        assert f"keyChange outcome is uncertain, status {status}" in notes
        assert "retrying POST" not in notes
        assert "keyChange rejected" not in notes
    if scenario == "roll-rebind":
        # The pending key settles the change on the first boot.
        assert (
            "the old account key names another ACME account URL; "
            "checking the pending key" in notes
        )
        assert "account key recovery failed" not in notes
        assert proc is first_proc, "roll-rebind needed a restart"
    if scenario in {"roll-pending-equivalent", "roll-replay-equivalent"}:
        # Another spelling of the account URL names the same account:
        # the pending key's 200 promotes it, and the old key's 200
        # allows the replay. Every kid POST still signs with the stored
        # account URL (RolloverHandler checks it).
        assert "the old account key names another ACME account URL" not in notes
        assert "account key recovery failed, status 200" not in notes
        if scenario == "roll-pending-equivalent":
            assert "account key recovery failed" not in notes
            assert proc is first_proc, "the pending key was not promoted at once"


def check_rollover_failure_log(scenario, notes):
    """Log lines of the local failure the scenario injected."""
    if scenario in ROLLOVER_STAGE_FAULTS:
        assert ROLLOVER_STAGE_FAULTS[scenario][1] in notes, scenario
    if scenario == "roll-parent-sync-interrupted":
        assert notes.count("fixture interrupted account key parent fsync") == 1
        assert notes.count("fixture flushed account key parent after interrupt") == 1
        assert "open or sync key dir component failed" not in notes
    if scenario == "roll-no-algorithms":
        assert "badSignatureAlgorithm, CA algorithms: (none usable)" in notes
    if scenario == "roll-no-threads":
        assert "autocert_pqc_account_rollover needs nginx threads" in notes
        assert "as post-quantum orders need a server built with threads" in notes


def check_rollover_posts(case):
    """The account POSTs the CA received."""
    ca = case.ca
    scenario = case.scenario
    alg = case.alg
    probes = []
    if scenario in ROLLOVER_UNCERTAIN or scenario in {
        "roll-crash",
        "roll-rebind",
        "roll-conflict-equivalent",
        "roll-conflict-dot-segment",
        "roll-conflict-bad-escape",
        "roll-conflict-kid-dot-segment",
        "roll-wrong-location",
        "roll-duplicate-location",
        "roll-old-alg-dropped",
        "roll-pending-equivalent",
        *KEY_CHANGE_APPLIED_UNCERTAIN,
    }:
        probes = [(True, alg), (True, "ML-DSA-65")]
    if scenario in {
        "roll-error",
        "roll-retry",
        "roll-nonce-limit",
        "roll-recovery-start-error",
        "roll-replay-equivalent",
    }:
        probes.append((True, alg))
    if scenario == "roll-hold-retry":
        # The second bootstrap registers again and then sends the change.
        probes = [(False, alg)]
    if scenario == "roll-late":
        probes.extend([(True, alg), (True, "ML-DSA-65")])
    assert ca.account_posts == [(False, alg), *probes], ca.account_posts
    if scenario in {"roll-old-alg-dropped", "roll-late"}:
        # Each account probe signs a nonce fetched for it, none carried over.
        assert ca.probe_nonces == ca.nonce_gets, (ca.probe_nonces, ca.nonce_gets)


def check_restart_rollover_off(case):
    """The promoted key registers again after a restart with rollover off."""
    ca = case.ca
    path = case.path
    log = case.log
    pending = case.pending
    proc = case.proc
    promoted = ca.key_file.read_bytes()
    assert not ca.failures, ca.failures
    stop_nginx(proc)
    # Stopping nginx may close a CA response already in flight. These
    # transport errors belong to the intentional restart boundary.
    # Drain first, so none is recorded after the list is cleared.
    drain_ca(ca)
    assert_teardown_failures(ca)
    config = path / "nginx.conf"
    config.write_text(
        config.read_text().replace(
            "autocert_pqc_account_rollover on;",
            "autocert_pqc_account_rollover off;",
        )
    )
    proc = case.start()
    wait_for(
        lambda: (
            len(ca.account_posts) == 2
            and log.read_text().count("ACME account registered, kid") == 2
        ),
        proc,
        ca,
        log,
        "restart did not register the existing ML-DSA-65 account",
    )
    assert ca.account_posts[-1] == (False, "ML-DSA-65")
    assert ca.key_file.read_bytes() == promoted and not pending.exists()
    assert len(ca.changes) == 1


def run_rollover_case(nginx, root, cert, tls_key, scenario):
    path = root / scenario
    path.mkdir()
    (path / "logs").mkdir()
    (path / "store").mkdir(mode=0o700)
    log = path / "error.log"
    log.touch()
    names = (NAME, OTHER) if scenario == "roll-mixed" else (NAME,)
    with ExitStack() as cleanup:
        ca = cleanup.enter_context(
            running_ca(path, scenario, cert, tls_key, names, factory=RolloverCA)
        )
        case = RolloverRun(cleanup, ca, path, scenario)
        case.cert = cert
        plant_rollover_state(case)
        if scenario == "roll-hold-other-ca":
            other_path = path / "other-ca"
            other_path.mkdir()
            case.other = cleanup.enter_context(
                running_ca(other_path, "unmapped", cert, tls_key, (OTHER,))
            )
        config = rollover_config(path, cert, ca, case.other)
        case.args = [nginx, "-p", path, "-c", config, "-e", log]
        if scenario in NO_MLDSA:
            check_no_mldsa(scenario, case.args, path, config)
            return
        if scenario in ROLLOVER_CONFIG_ERRORS:
            check_rollover_config_refused(case)
            return

        setup_rollover_env(case)
        if scenario == "roll-hold-serves":
            issue_before_hold(case)
        case.start()
        if scenario == "roll-publish-collision":
            check_publish_collision(case)
            return
        if scenario in ROLLOVER_HELD:
            check_rollover_held(case)
            return
        if scenario == "roll-hold-retry":
            release_held_rollover(case)
        if scenario == "roll-marker-old-bad-key":
            check_marker_old_bad_key(case)
            return
        if scenario in ROLLOVER_MARKERS:
            check_marker(case)
            return
        if scenario == "roll-crash":
            crash_and_restart(case)

        if scenario == "roll-reload":
            check_reload(case)
            return
        if scenario in {"roll-pending-other", "roll-pending-kid-dot-segment"}:
            check_pending_other(case)
            return
        if scenario == "roll-replay-conflict":
            check_replay_conflict(case)
            return

        case.first_proc = case.proc
        if (
            scenario in ROLLOVER_UNCERTAIN
            or scenario
            in {
                "roll-recovery-start-error",
                "roll-replay-sync-error",
                "roll-conflict-fragment",
                "roll-conflict-invalid-byte",
                "roll-conflict-compare-fault",
                "roll-conflict-type-empty",
                "roll-conflict-bad-nonce",
                "roll-same-conflict-bad-nonce",
                "roll-conflict-dup-type",
                "roll-same-conflict-dup-type",
                "roll-conflict-type-number",
                "roll-conflict-other-origin",
                "roll-off-unresolved",
                "roll-rebind-unapplied",
                *KEY_CHANGE_REPLAY_REJECTIONS,
                *KEY_CHANGE_UNCERTAIN_PROBLEMS,
            }
        ) and check_unresolved_rollover(case):
            return

        wait_rollover_published(case)
        expected = "ML-DSA-65" if scenario in ROLLOVER_PQ else case.alg
        changes = check_rollover_account(case, expected)
        notes = case.log.read_text()
        check_rollover_outcome_log(case, notes)
        check_rollover_failure_log(scenario, notes)
        check_rollover_posts(case)

        if scenario in {"roll-p256", "roll-eab"}:
            check_restart_rollover_off(case)
        assert ca.eab_checked == (2 if scenario == "roll-eab" else 0)
        assert not ca.failures, ca.failures

    print(f"PASS {scenario}: {changes} keyChange POST(s), active account {expected}")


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
        assert ca is None or not ca.failures, ca.failures
        if predicate():
            return
        time.sleep(0.05)
    events = [line for line in log.read_text().splitlines() if "autocert:" in line]
    raise AssertionError(f"{explanation}: {events[-14:]}")


def plant_working_classical(path, ca):
    """Store a working pair that is inside the renewal window."""
    leaf, key = path / "working.pem", path / "working.key"
    request, extensions = path / "working.csr", path / "working.ext"
    openssl(
        "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384",
        "-nodes", "-subj", f"/CN={NAME}", "-keyout", key, "-out", request,
    )  # fmt: skip
    extensions.write_text(f"subjectAltName=DNS:{NAME}\n", encoding="ascii")
    now = int(time.time())
    openssl(
        "x509", "-req", "-in", request, "-CA", ca.cert, "-CAkey", ca.key,
        "-set_serial", 1000, "-extfile", extensions, "-out", leaf,
        "-not_before", time.strftime("%Y%m%d%H%M%SZ", time.gmtime(now - 2 * 86400)),
        "-not_after", time.strftime("%Y%m%d%H%M%SZ", time.gmtime(now + 1800)),
    )  # fmt: skip
    plant_classical_certificate(path, [NAME], leaf, key)


def check_classical_refused(path, ca, nginx_args, proc, cleanup):
    """The CA issues a certificate the TLS library refuses. A working stored
    pair stays and is served, and the next order waits for the hold; with none
    stored the refused one is kept."""
    log = path / "error.log"
    stored = path / "store" / NAME
    files = (stored / "fullchain.pem", stored / "privkey.pem")
    record = path / "store" / ".autocert-refused" / NAME
    reason = "(ca key too small)"

    def no_order_in(sweeps, orders, when):
        """That many more sweeps start, so all but the last are complete."""
        start = "autocert: scheduler sweep starting"
        seen = log.read_text().count(start)

        def swept():
            assert len(ca.classic_orders) == orders, (
                f"another order {when}",
                ca.classic_orders,
            )
            return log.read_text().count(start) >= seen + sweeps

        wait_for(swept, proc, ca, log, f"no sweeps {when}", timeout=30)

    if ca.scenario == "classical-refused-first":
        wait_for(
            lambda: f'certificate issued and stored for "{NAME}"' in log.read_text(),
            proc,
            ca,
            log,
            "the only certificate was not stored",
        )
        assert f"{reason}; storing it, as no stored one works" in log.read_text()
        chain = files[0].read_bytes()
        assert chain.endswith((path / "weak-issuer.pem").read_bytes()), chain
        no_order_in(3, 1, "after the refused certificate was stored")
        assert not record.exists(), "a stored certificate left a refusal record"
        print("PASS classical-refused-first: stored with a warning, one order")
        return
    before = [file.read_bytes() for file in files]
    refusal = f"{reason}; not storing it, the stored one works"

    def unchanged(when):
        assert [file.read_bytes() for file in files] == before, (
            f"stored pair changed {when}",
            [line for line in log.read_text().splitlines() if "autocert:" in line][-6:],
        )
        classical_tls(path / "nginx.sock", ca, before[0])

    def refused(count, when):
        wait_for(
            lambda: (
                log.read_text().count(refusal) >= count
                or files[0].read_bytes() != before[0]
            ),
            proc,
            ca,
            log,
            f"no certificate was refused {when}",
        )
        unchanged(when)
        # The record follows the message.
        ordered = int(ca.classic_orders[-1][1])
        wait_for(
            lambda: record.is_file() and int(record.read_bytes()) >= ordered,
            proc,
            ca,
            log,
            f"the refusal was not recorded {when}",
        )
        assert int(record.read_bytes()) <= time.time(), record.read_bytes()

    wait_for(
        (path / "nginx.sock").exists, proc, ca, log, "nginx did not start listening"
    )
    refused(1, "by the first order")
    # The test backoff alone would allow the next order after 5 s.
    no_order_in(3, 1, "during the hold")
    unchanged("during the hold")

    stop_nginx(proc)
    ca.account_again = True
    kept = record.read_bytes()
    proc = subprocess.Popen(nginx_args, stdout=subprocess.DEVNULL)
    cleanup.callback(stop_nginx, proc)
    no_order_in(2, 1, "after the restart")
    unchanged("after the restart")
    assert record.read_bytes() == kept, "the restart changed the refusal record"

    # The same refusal, but its hold ends soon after this restart.
    stop_nginx(proc)
    ends = int(time.time()) + 8
    record.write_text(str(ends - REFUSED_HOLD), encoding="ascii")
    proc = subprocess.Popen(nginx_args, stdout=subprocess.DEVNULL)
    cleanup.callback(stop_nginx, proc)
    wait_for(
        lambda: len(ca.classic_orders) >= 2,
        proc,
        ca,
        log,
        "no order after the hold",
        timeout=30,
    )
    late = ca.classic_orders[1][1] - ends
    assert late >= 0, ("ordered before the hold ended", late)
    refused(2, "by the order after the hold")
    no_order_in(2, 2, "during the second hold")
    assert log.read_text().count(refusal) == 2, "a refusal without an order"
    assert f'certificate issued and stored for "{NAME}"' not in log.read_text()
    print(
        "PASS classical-refused: stored pair kept, one order per hold, "
        f"the next {late:.1f}s after its end"
    )


def check_classical_hold(path, ca, other, proc, log):
    """The CA has the CSR and asks for a wait. Another CA renews meanwhile; the
    same order goes on afterwards, or a new one after a reload."""
    scenario = ca.scenario
    reload = scenario == "classical-long-hold-reload"
    download = scenario == "classical-download-hold"
    wait_for(
        lambda: ca.hold_started is not None,
        proc,
        ca,
        log,
        "classical CA did not enter its hold",
    )
    wait_for(
        lambda: other.downloads == [CLASSIC],
        proc,
        ca,
        log,
        "other CA renewal remained blocked by the hold",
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
    assert time.monotonic() < ca.hold_started + CLASSIC_HOLD - 1, (
        "other CA did not finish during the wait"
    )
    assert ca.created == ca.finalized == [CLASSIC]
    assert ca.downloads == ([CLASSIC] if download else [])
    assert "deferring classical retry" in log.read_text()
    waiting = f'order for "{NAME}" is waiting for the CA until '
    orders = 1
    if reload:
        orders = 2
        assert waiting in log.read_text()
        ca.account_again = other.account_again = True
        proc.send_signal(signal.SIGHUP)
        wait_for(
            lambda: len(ca.finalized) == orders,
            proc,
            ca,
            log,
            "no new order after the reload",
            timeout=8,
        )
        assert time.monotonic() < ca.hold_started + CLASSIC_HOLD, (
            "new order only after the old wait"
        )
    wait_for(
        lambda: f'certificate provisioned for "{NAME}"' in log.read_text(),
        proc,
        ca,
        log,
        "no certificate after the wait",
        timeout=CLASSIC_HOLD + 8,
    )
    assert ca.created == ca.finalized == [CLASSIC] * orders, (
        "newOrder and finalize",
        ca.created,
        ca.finalized,
    )
    assert ca.downloads == [CLASSIC] * (2 if download else 1), ca.downloads
    stored = path / "store" / NAME
    assert (
        openssl("x509", "-in", stored / "fullchain.pem", "-noout", "-pubkey")[0]
        == openssl("pkey", "-in", stored / "privkey.pem", "-pubout")[0]
    ), "stored certificate does not match the stored key"
    text = log.read_text()
    assert waiting in text
    assert text.count(f'starting ACME order for "{NAME}"') == orders
    assert text.count(f'continuing ACME order for "{NAME}"') == 2 - orders
    assert f'ACME order failed for "{NAME}"' not in text
    if reload:
        polled = [index for index, _ in ca.classic_polls]
        assert polled.count(0) == 1, ("dropped order was polled again", polled)
    else:
        resumed = min(at for _, at in ca.classic_polls if at > ca.hold_started)
        # The deadline is in whole seconds: up to one is lost.
        assert resumed - ca.hold_started >= CLASSIC_HOLD - 1, (
            "order polled before Retry-After elapsed"
        )
    print(f"PASS {scenario}: other CA renewed during a {CLASSIC_HOLD}s hold")


def run_case(nginx, root, cert, key, scenario):
    if scenario in LIVE_CHALLENGES:
        check_live_challenge_order(nginx, root / scenario, cert, key, scenario)
        return
    if scenario == "ari-bad-window-local":
        for variant in ARI_BAD_WINDOW:
            run_case(nginx, root, cert, key, variant)
        return
    if scenario == "pq-strict-landmark":
        check_pq_strict_landmark(nginx, root / scenario)
        return
    if scenario == "pq-strict-separate-listeners":
        check_pq_strict_separate_listeners(nginx, root / scenario)
        check_pq_classical_routes(nginx, root / "pq-classical-routes")
        for mixed in (False, True):
            check_pq_classical_wildcard(nginx, root / f"wildcard-{mixed}", mixed=mixed)
        return
    if scenario == "pq-strict-routing":
        check_pq_strict_routing(nginx, root / scenario)
        return
    if scenario == "pq-strict-lifecycle":
        check_pq_strict_lifecycle(nginx, root / scenario)
        return
    if scenario == "pq-strict-credentials":
        for source in ("static", "inherited", "bootstrap"):
            check_pq_strict_credentials(
                nginx, root / scenario / source, source, cert, key
            )
        return
    if scenario in MLDSA:
        run_mldsa_case(nginx, root, cert, key, scenario)
        return
    if scenario in RECOVERY:
        run_recovery_case(nginx, root, cert, key, scenario)
        return
    if scenario in ROLLOVER or scenario in {"roll-no-provider", "roll-no-threads"}:
        run_rollover_case(nginx, root, cert, key, scenario)
        return
    path = root / scenario
    path.mkdir()
    (path / "logs").mkdir()
    (path / "store").mkdir(mode=0o700)
    log = path / "error.log"
    log.touch()
    with ExitStack() as cleanup:
        names = (
            (NAME, OTHER)
            if scenario
            in {
                "crossed-hold",
                "mixed-policy",
                "ari-retry-min",
                "ari-429-hold",
                "ari-serial-order",
                "ari-quit-inflight",
                "ari-tail-due",
            }
            else (NAME, OTHER, THIRD)
            if scenario in {"ari-chain-due-first", "ari-bootstrap-overlap"}
            else (OTHER, THIRD, NAME)
            if scenario == "ari-fresh-ahead-due"
            else (OTHER, THIRD)
            if scenario == "ari-classical-due"
            else (NAME,)
        )
        ca = cleanup.enter_context(running_ca(path, scenario, cert, key, names))
        other = None
        if scenario == "ari-bootstrap-overlap":
            other_path = path / "dead-ca"
            other_path.mkdir()
            other = cleanup.enter_context(
                running_ca(other_path, "ari-dead-ca", cert, key, (DEAD,))
            )
        elif scenario in {"preallocation-hold", *CLASSIC_HOLDS}:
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
        f"autocert_pqc_profile {pqc_directory} {PQ} "
        f"{PQ_LEAF_ALGS.get(scenario, 'ML-DSA-65')};"
        if classic and scenario != "mtc-ca-without-profile"
        else ""
    )
    mode = (
        "autocert_pqc off;"
        if scenario in {"off", *CLASSIC_HOLDS, *CLASSIC_REFUSED}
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
            "pq-renew",
            *ARI_CASES,
        }
        else "1s"
    )
    # An MTC proof is not an X.509 signature, so a chain anchor cannot pass it.
    unanchored = {
        "pq-mtc",
        "pq-store-unanchored",
        *MTC_EXPECT,
        *CLASSIC_REFUSED,
    } - {"pq-mtc-good-issuance"}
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
    # A reload needs a new worker: with "master_process off" nginx has no
    # connections left for the new cycle. "user root" keeps a root run's
    # worker able to use the store.
    master = (
        "master_process on;\nuser root;"
        if scenario == "classical-long-hold-reload"
        else "master_process off;"
    )
    other_server = (
        f"""
    server {{ listen {listener} ssl;
        server_name {other.names[0]}; autocert on;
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
    if scenario == "ari-chain-due-first":
        primary_names = f"{OTHER} {THIRD}"  # check_ari_chain adds NAME
    metrics = (
        f"server {{ listen unix:{path}/metrics.sock;"
        " location = /metrics { autocert_metrics; } }"
        if scenario in {"pq-select", "pq-truncated", *ALT_STORE_CASES}
        else ""
    )
    config.write_text(
        f"""
daemon off;
{master}
pid {path}/nginx.pid;
error_log {log} debug;
events {{ worker_connections 64; }}
http {{
    autocert_ca {ca.base}/directory;
    autocert_ca_trusted_certificate {cert};
    {issuance}
    {mtc}
    autocert_store_path {path}/store;
    autocert_store_layout {"certbot" if scenario in CERTBOT_CASES else "default"};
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
    {metrics}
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
    if scenario in NO_MLDSA:
        check_no_mldsa(scenario, nginx_args, path, config)
        return
    if scenario == "pq-alt-publish-fail":
        reserved = pq_snapshot(path).with_name("standalone.tmp")
        reserved.parent.parent.mkdir(mode=0o700)
        reserved.parent.mkdir(mode=0o700)
        target = path / "reserved-target"
        target.write_bytes(b"fixture data")
        reserved.symlink_to(target)
    if scenario == "classical-refused":
        plant_working_classical(path, ca)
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
    if scenario in CLASSIC_REFUSED:
        check_classical_refused(path, ca, nginx_args, proc, cleanup)
        return
    if scenario == "pq-store-first-crash":
        check_pq_first_crash(path, ca, nginx_args, proc, cleanup)
        return
    if scenario.startswith("pq-store-noreplace"):
        check_pq_noreplace(path, ca, nginx_args, proc, cleanup, scenario)
        return
    if scenario == "pq-order-44":
        check_pq_order_44(path, ca, proc)
        return
    if scenario == "pq-cache":
        check_pq_cache(path, ca, nginx_args, proc)
        return
    if scenario == "pq-select":
        check_pq_select(path, ca, nginx_args, proc)
        return
    if scenario == "pq-select-strict":
        check_pq_strict(path, ca, nginx_args, proc)
        return
    if scenario == "pq-hot":
        check_pq_hot(path, ca, nginx_args, proc)
        return
    if scenario == "pq-renew":
        check_pq_renew(path, ca, nginx_args, proc, cleanup)
        return
    if scenario == "pq-store-damaged":
        check_pq_store_damaged(path, ca, nginx_args, proc, cleanup)
        return
    if scenario == "pq-renew-multiworker":
        check_pq_renew_multiworker(path, ca, nginx_args, proc, cleanup)
        return
    if scenario in ARI_CASES:
        if scenario == "ari-bootstrap-overlap":
            check_ari_overlap(path, ca, other, nginx_args, proc, cleanup)
            return
        check_ari(path, ca, nginx_args, proc, cleanup)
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
        check_pq_backoff(ca, log)
        print("PASS pq-alt-publish-fail: no alternate poll without publication")
        return
    if scenario in CLASSIC_HOLDS:
        check_classical_hold(path, ca, other, proc, log)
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
            # preallocation-hold spends 10 s of this wait in its Retry-After.
            timeout=30
            if scenario
            in {"classical-crossed-hold", "pq-alt-classical", "preallocation-hold"}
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
        check_pq_backoff(ca, log)
        print("PASS pq-poll-exhausted: final 429 released the paused order")
        return
    if scenario in {*PQ_REJECTED, "pq-mtc", *MTC_EXPECT}:
        check_pq_download(scenario, log, proc, ca, hashes)
        if scenario == "pq-mtc-landmark-expiring" and mtc_expect() == "verify":
            check_mtc_landmark_lapse(log, proc, ca)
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
        check_pq_backoff(ca, log)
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
        # PQC-11a: a PQ order that failed after creation is retried after
        # its backoff step; here the retry succeeds.
        "gateway-after-new-order": 1,
        "lost-new-order-response": 1,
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
    if scenario == "mismatch":
        # PQC-11a: the CA keeps answering the wrong profile, so the created
        # order fails again on its retry after the first backoff step.
        wait_for(
            lambda: log.read_text().count("ML-DSA-65 order failed") == 2,
            proc,
            ca,
            log,
            "mismatched PQ order was not retried after its backoff",
        )
    if scenario in {"mismatch", "gateway-after-new-order", "lost-new-order-response"}:
        # NGX_AUTOCERT_TEST backoff base 5s, less ngx_time() truncation.
        assert len(ca.pq_times) == 2, ca.pq_times
        assert ca.pq_times[1] - ca.pq_times[0] > 4, ca.pq_times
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
                    2
                    if scenario
                    in {
                        "mismatch",
                        "gateway-after-new-order",
                        "lost-new-order-response",
                    }
                    else 1
                    if scenario == "ambiguous-poll-status"
                    else pq_expected
                )
            ),
        ], ca.created
    count = {
        "bad-nonce": 2,
        "bad-nonce-refresh-failure": 2,
        "mismatch": 2,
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
        "gateway-after-new-order": 2,
        "lost-new-order-response": 2,
        "pq-processing": 1,
        "classical-crossed-hold": 1,
        "alpn-crossed-hold": 1,
    }.get(scenario, 0)
    if scenario in {*MALFORMED, "oversized"}:
        count = 1
    assert len(ca.pq_posts) == count, (scenario, len(ca.pq_posts))
    if scenario == "bad-nonce-refresh-failure":
        check_refused_nonce_dropped(ca)
    if scenario == "mixed-policy":
        assert ca.pq_names == [], ca.pq_names
    check_pq_backoff(ca, log)
    assert all(
        value == hashlib.sha256(chain.read_bytes()).digest()
        for chain, value in hashes.items()
    )
    print(
        f"PASS {scenario}: classical P-384 published once per name, PQ POSTs={count}",
        flush=True,
    )


def expand_scenarios(selected):
    """Expand the ari-bad-window-local aggregate and drop repeats, in order.

    run_case reuses one directory per scenario name, so a member named both
    directly and through the aggregate would hit FileExistsError.
    """
    expanded = []
    for scenario in selected:
        for member in (
            ARI_BAD_WINDOW if scenario == "ari-bad-window-local" else (scenario,)
        ):
            if member not in expanded:
                expanded.append(member)
    return expanded


# Every scenario a run without scenario arguments covers, in run order. This is
# the only list: the CI shards are computed from it.
DEFAULT_SCENARIOS = (
    *CLASSIC_REFUSED,
    "baseline",
    "auto-tls-alpn-order",
    "auto-dns-order",
    "bad-nonce",
    "bad-nonce-refresh-failure",
    *MLDSA,
    *RECOVERY,
    *ROLLOVER,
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
    "classical-long-hold-reload",
    "pq-poll-exhausted",
    "mixed-policy",
    "pq-store-default",
    "pq-order-44",
    "pq-cache",
    "pq-select",
    "pq-hot",
    "pq-renew",
    "pq-renew-multiworker",
    "pq-store-damaged",
    *sorted(ARI_CASES),
    "pq-store-noreplace",
    "pq-store-noreplace-crash",
    ALT_CRASH,
    "pq-store-noreplace-race",
    "pq-store-noreplace-cleanup",
    "pq-store-noreplace-cleanup-flush",
    "pq-store-certbot",
    "pq-store-unanchored",
    "pq-store-recovery",
    "pq-store-first-crash",
    "pq-store-chain-expiry",
    "pq-store-chain-notyet",
    *sorted(ALT_STORE_CASES),
    *PQ_REJECTED,
    "pq-mtc",
    *MTC_EXPECT,
    *MTC_CONFIG,
    *ALT_EXPECT,
)

# Rough seconds per scenario, from the CI log of 2026-12-22. They only balance
# the shards; an unlisted scenario gets DEFAULT_WEIGHT and still runs.
DEFAULT_WEIGHT = 8
SCENARIO_WEIGHTS = {
    **dict.fromkeys((*MLDSA, *RECOVERY, *ROLLOVER), 3),
    **dict.fromkeys((*MALFORMED, *MTC_CONFIG), 2),
    **dict.fromkeys((*PQ_REJECTED, *MTC_EXPECT, *ALT_EXPECT), 4),
    **dict.fromkeys(
        (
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
            "classical-long-hold-reload",
            "pq-poll-exhausted",
        ),
        25,
    ),
    "roll-retry": 35,
    "roll-hold-retry": 35,
    "preallocation-hold": 30,
    "mixed-policy": 60,
    "pq-store-default": 70,
    **dict.fromkeys(("pq-cache", "pq-select", "pq-hot", "pq-renew"), 15),
    **dict.fromkeys(ARI_CASES, 35),
    **dict.fromkeys(("ari-absent-no-get", "ari-no-aki-no-get"), 8),
    "ari-late-window-min": 60,
    "ari-bootstrap-overlap": 72,
    "ari-quit-inflight": 14,
    "ari-same-validity": 27,
    "ari-recheck-error": 85,
    **{name: 20 for name in DEFAULT_SCENARIOS if name.startswith("pq-store-no")},
    **dict.fromkeys(("pq-store-recovery", "pq-store-first-crash"), 20),
    "pq-store-damaged": 35,
    "classical-refused": 50,
    "classical-refused-first": 20,
}
# Shard 1 of run.sh also runs the other fixtures and builds.
FIRST_SHARD_EXTRA = 120


def shard_scenarios(index, total, scenarios=DEFAULT_SCENARIOS):
    """Scenarios of shard index (1-based) of total, heaviest placed first."""
    if not 1 <= index <= total:
        raise ValueError(f"no shard {index} of {total}")
    load = [FIRST_SHARD_EXTRA if shard == 0 else 0 for shard in range(total)]
    owner = {}

    def weight(name):
        return SCENARIO_WEIGHTS.get(name, DEFAULT_WEIGHT)

    for name in sorted(scenarios, key=weight, reverse=True):
        owner[name] = load.index(min(load))
        load[owner[name]] += weight(name)
    return [name for name in scenarios if owner[name] == index - 1]


def parse_shard(value):
    match = re.fullmatch(r"([1-9])/([1-9])", value)
    if not match or int(match[1]) > int(match[2]):
        raise argparse.ArgumentTypeError(f"shard must be K/N: {value!r}")
    return int(match[1]), int(match[2])


def main():
    if not __debug__:
        raise SystemExit("fixture requires assertions")
    parser = argparse.ArgumentParser()
    parser.add_argument("nginx", type=lambda arg: str(Path(arg).resolve()))
    parser.add_argument("scenarios", nargs="*")
    parser.add_argument("--shard", type=parse_shard, metavar="K/N")
    args = parser.parse_args()
    if args.shard and args.scenarios:
        parser.error("--shard cannot be combined with scenario names")
    if args.shard:
        scenarios = shard_scenarios(*args.shard)
    else:
        scenarios = expand_scenarios(args.scenarios) or DEFAULT_SCENARIOS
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
            "-addext",
            "subjectKeyIdentifier=hash",
            "-keyout",
            key,
            "-out",
            cert,
        )
        for scenario in scenarios:
            began = time.monotonic()
            run_case(args.nginx, root, cert, key, scenario)
            print(f"TIME {scenario} {time.monotonic() - began:.1f}s", flush=True)
            if os.environ.get("PQC_COMPLETION_MANIFEST"):
                manifest_path = os.environ["PQC_COMPLETION_MANIFEST"]
                completion_id = os.environ.get("PQC_COMPLETION_ID", "fixture")
                with open(manifest_path, "a", encoding="utf-8") as manifest:
                    manifest.write(f"{completion_id}:{scenario}\n")


if __name__ == "__main__":
    main()
