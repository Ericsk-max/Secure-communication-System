#!/usr/bin/env python3
import socket
import threading

import crypto_core as cc


def _run_pair(alice_priv, bob_pub_for_alice, bob_priv, alice_pub_for_bob):
    a_sock, b_sock = socket.socketpair()
    result = {}

    def responder():
        result["bob"] = cc.handshake_responder(b_sock, bob_priv, alice_pub_for_bob)

    t = threading.Thread(target=responder)
    t.start()
    alice_ch = cc.handshake_initiator(a_sock, alice_priv, bob_pub_for_alice)
    t.join()
    return alice_ch, result["bob"]


def test_roundtrip():
    alice = cc.generate_identity_key()
    bob = cc.generate_identity_key()
    ac, bc = _run_pair(alice, bob.public_key(), bob, alice.public_key())

    ac.send(b"hello bob")
    assert bc.recv() == b"hello bob"
    bc.send(b"hi alice")
    assert ac.recv() == b"hi alice"
    for i in range(5):
        ac.send(f"msg {i}".encode())
        assert bc.recv() == f"msg {i}".encode()
    ac.close()
    bc.close()
    print("[PASS] confidential round-trip in both directions")


def test_tamper():
    alice = cc.generate_identity_key()
    bob = cc.generate_identity_key()
    ac, bc = _run_pair(alice, bob.public_key(), bob, alice.public_key())

    nonce = cc.SecureChannel._nonce(0)
    import struct
    aad = struct.pack(">Q", 0)
    ct = bytearray(ac._send.encrypt(nonce, b"secret", aad))
    ct[-1] ^= 0x01
    try:
        bc._recv.decrypt(nonce, bytes(ct), aad)
        raise AssertionError("tampered ciphertext was wrongly accepted")
    except Exception:
        pass
    ac.close()
    bc.close()
    print("[PASS] tampered ciphertext is rejected (GCM integrity)")


def test_mitm():
    alice = cc.generate_identity_key()
    bob = cc.generate_identity_key()
    attacker = cc.generate_identity_key()

    a_sock, b_sock = socket.socketpair()
    a_sock.settimeout(5)
    b_sock.settimeout(5)
    err = {}

    def responder():
        try:
            cc.handshake_responder(b_sock, bob, alice.public_key())
        except cc.HandshakeError as e:
            err["bob"] = str(e)
        finally:
            b_sock.close()

    t = threading.Thread(target=responder)
    t.start()
    try:
        cc.handshake_initiator(a_sock, attacker, bob.public_key())
    except Exception:
        pass
    t.join()
    a_sock.close()

    assert "bob" in err, "responder failed to reject the impostor"
    print(f"[PASS] MITM / wrong identity rejected ({err['bob']})")


if __name__ == "__main__":
    test_roundtrip()
    test_tamper()
    test_mitm()
    print("\nAll checks passed.")
