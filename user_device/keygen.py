"""Generate the user-device Ed25519 key K_U (software stand-in for a passkey).

The private key is written only under keys/user_device/ (mode 0600) and is
loaded only by the user_device service. The public key goes to keys/ku_pub.hex
for registration with G (POST /v1/device).
"""
import argparse
import os
from pathlib import Path

from nacl.signing import SigningKey


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--out", default="keys")
    p.add_argument("--force", action="store_true")
    a = p.parse_args()
    out = Path(a.out)
    sk_path = out / "user_device" / "ku_sk.hex"
    pk_path = out / "ku_pub.hex"
    if sk_path.exists() and not a.force:
        raise SystemExit(f"{sk_path} exists (use --force)")
    sk_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    sk = SigningKey.generate()
    fd = os.open(sk_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(sk.encode().hex())
    pk_path.write_text(sk.verify_key.encode().hex())
    print(f"K_U public key = {sk.verify_key.encode().hex()}")


if __name__ == "__main__":
    main()
