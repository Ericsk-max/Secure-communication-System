import os
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTO = b"secure-comms-v1"

RAW = serialization.Encoding.Raw
RAW_PUB = serialization.PublicFormat.Raw


def generate_identity_key():
    return Ed25519PrivateKey.generate()


def save_identity_key(priv, path):
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    with open(path, "wb") as f:
        f.write(pem)


def save_identity_pub(priv, path):
    pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with open(path, "wb") as f:
        f.write(pem)


def load_identity_key(path):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def load_identity_pub(path):
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def send_frame(sock, data: bytes):
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_frame(sock) -> bytes:
    header = _recv_exact(sock, 4)
    if not header:
        return b""
    (length,) = struct.unpack(">I", header)
    return _recv_exact(sock, length)


def _recv_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return b""
        buf += chunk
    return buf


def _sign_transcript(identity_priv, role: bytes, eph_pub_raw: bytes) -> bytes:
    return identity_priv.sign(PROTO + role + eph_pub_raw)


def _verify_transcript(peer_identity_pub, role: bytes, eph_pub_raw: bytes, sig: bytes):
    peer_identity_pub.verify(sig, PROTO + role + eph_pub_raw)


def _derive_keys(shared: bytes, init_pub: bytes, resp_pub: bytes):
    salt = init_pub + resp_pub

    def hkdf(info):
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=info,
        ).derive(shared)

    key_i2r = hkdf(PROTO + b"|init->resp")
    key_r2i = hkdf(PROTO + b"|resp->init")
    return key_i2r, key_r2i


def handshake_initiator(sock, my_identity_priv, peer_identity_pub):
    eph = X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes(RAW, RAW_PUB)
    sig = _sign_transcript(my_identity_priv, b"init", eph_pub)

    send_frame(sock, eph_pub + sig)

    msg = recv_frame(sock)
    if len(msg) != 96:
        raise HandshakeError("malformed handshake response")
    peer_eph_pub, peer_sig = msg[:32], msg[32:]
    try:
        _verify_transcript(peer_identity_pub, b"resp", peer_eph_pub, peer_sig)
    except InvalidSignature:
        raise HandshakeError("peer identity signature failed -- possible MITM")

    shared = eph.exchange(X25519PublicKey.from_public_bytes(peer_eph_pub))
    key_i2r, key_r2i = _derive_keys(shared, eph_pub, peer_eph_pub)
    return SecureChannel(sock, send_key=key_i2r, recv_key=key_r2i)


def handshake_responder(sock, my_identity_priv, peer_identity_pub):
    msg = recv_frame(sock)
    if len(msg) != 96:
        raise HandshakeError("malformed handshake request")
    peer_eph_pub, peer_sig = msg[:32], msg[32:]
    try:
        _verify_transcript(peer_identity_pub, b"init", peer_eph_pub, peer_sig)
    except InvalidSignature:
        raise HandshakeError("peer identity signature failed -- possible MITM")

    eph = X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes(RAW, RAW_PUB)
    sig = _sign_transcript(my_identity_priv, b"resp", eph_pub)

    send_frame(sock, eph_pub + sig)

    shared = eph.exchange(X25519PublicKey.from_public_bytes(peer_eph_pub))
    key_i2r, key_r2i = _derive_keys(shared, peer_eph_pub, eph_pub)
    return SecureChannel(sock, send_key=key_r2i, recv_key=key_i2r)


class SecureChannel:
    def __init__(self, sock, send_key: bytes, recv_key: bytes):
        self.sock = sock
        self._send = AESGCM(send_key)
        self._recv = AESGCM(recv_key)
        self._send_ctr = 0
        self._recv_ctr = 0

    @staticmethod
    def _nonce(counter: int) -> bytes:
        return b"\x00\x00\x00\x00" + struct.pack(">Q", counter)

    def send(self, plaintext: bytes):
        nonce = self._nonce(self._send_ctr)
        aad = struct.pack(">Q", self._send_ctr)
        ct = self._send.encrypt(nonce, plaintext, aad)
        send_frame(self.sock, ct)
        self._send_ctr += 1

    def recv(self) -> bytes | None:
        ct = recv_frame(self.sock)
        if not ct:
            return None
        nonce = self._nonce(self._recv_ctr)
        aad = struct.pack(">Q", self._recv_ctr)
        pt = self._recv.decrypt(nonce, ct, aad)
        self._recv_ctr += 1
        return pt

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


class HandshakeError(Exception):
    pass
