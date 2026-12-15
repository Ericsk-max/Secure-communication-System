#!/usr/bin/env python3
import os

import crypto_core as cc

KEY_DIR = "keys"


def make(name):
    priv = cc.generate_identity_key()
    cc.save_identity_key(priv, os.path.join(KEY_DIR, f"{name}_identity.pem"))
    cc.save_identity_pub(priv, os.path.join(KEY_DIR, f"{name}_identity_pub.pem"))
    print(f"  {name:<6} -> keys/{name}_identity.pem (private)")
    print(f"  {name:<6} -> keys/{name}_identity_pub.pem (public)")


def main():
    os.makedirs(KEY_DIR, exist_ok=True)
    print("Generating Ed25519 identity keys...")
    make("alice")
    make("bob")
    print("\nDone. Keep the *_identity.pem files secret; share only *_pub.pem.")


if __name__ == "__main__":
    main()
