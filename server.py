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
            print(f"\n[Alice] {msg.decode(errors='replace')}\n[Bob] > ", end="", flush=True)
        stop.set()

    t = threading.Thread(target=reader, daemon=True)
    t.start()

    try:
        while not stop.is_set():
            try:
                line = input("[Bob] > ")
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
    ap = argparse.ArgumentParser(description="Secure comms server (Bob)")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=9000)
    args = ap.parse_args()

    if not os.path.exists("keys/bob_identity.pem"):
        sys.exit("Missing keys. Run:  python3 genkeys.py")

    my_priv = cc.load_identity_key("keys/bob_identity.pem")
    alice_pub = cc.load_identity_pub("keys/alice_identity_pub.pem")

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(1)
    print(f"[*] Bob listening on {args.host}:{args.port} ... (Ctrl-C to quit)")

    try:
        conn, addr = srv.accept()
    except KeyboardInterrupt:
        sys.exit("\n[*] shutting down.")
    print(f"[*] connection from {addr[0]}:{addr[1]}")

    try:
        channel = cc.handshake_responder(conn, my_priv, alice_pub)
    except cc.HandshakeError as e:
        conn.close()
        sys.exit(f"[!] handshake failed: {e}")

    print("[*] secure channel established (X25519 + Ed25519 + AES-256-GCM).")
    print("[*] Type messages and press Enter. Type /quit to exit.\n")
    chat_loop(channel)
    srv.close()


if __name__ == "__main__":
    main()
