#!/usr/bin/env python3
import argparse
import os
import socket
import sys
import threading

import crypto_core as cc


def chat_loop(channel):
    stop = threading.Event()

    def reader():
        while not stop.is_set():
            try:
                msg = channel.recv()
            except Exception as e:
                if not stop.is_set():
                    print(f"\n[!] decryption/receive error: {e}")
                break
            if msg is None:
                print("\n[*] peer disconnected.")
                break
            print(f"\n[Bob] {msg.decode(errors='replace')}\n[Alice] > ", end="", flush=True)
        stop.set()

    t = threading.Thread(target=reader, daemon=True)
    t.start()

    try:
        while not stop.is_set():
            try:
                line = input("[Alice] > ")
            except EOFError:
                break
            if line.strip() == "/quit":
                break
            if stop.is_set():
                break
            channel.send(line.encode())
    finally:
        stop.set()
        channel.close()


def main():
    ap = argparse.ArgumentParser(description="Secure comms client (Alice)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9000)
    args = ap.parse_args()

    if not os.path.exists("keys/alice_identity.pem"):
        sys.exit("Missing keys. Run:  python3 genkeys.py")

    my_priv = cc.load_identity_key("keys/alice_identity.pem")
    bob_pub = cc.load_identity_pub("keys/bob_identity_pub.pem")

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.connect((args.host, args.port))
    except OSError as e:
        sys.exit(f"[!] could not connect to {args.host}:{args.port} -- {e}")
    print(f"[*] connected to Bob at {args.host}:{args.port}")

    try:
        channel = cc.handshake_initiator(sock, my_priv, bob_pub)
    except cc.HandshakeError as e:
        sock.close()
        sys.exit(f"[!] handshake failed: {e}")

    print("[*] secure channel established (X25519 + Ed25519 + AES-256-GCM).")
    print("[*] Type messages and press Enter. Type /quit to exit.\n")
    chat_loop(channel)


if __name__ == "__main__":
    main()
