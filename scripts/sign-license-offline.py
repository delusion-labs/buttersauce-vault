#!/usr/bin/env python3
import argparse
import getpass
import json
import os
import subprocess
import tempfile
from pathlib import Path


def command(args: list[str], passphrase: str | None = None) -> bytes:
    return subprocess.run(
        args,
        check=True,
        input=None if passphrase is None else (passphrase + "\n").encode(),
        stdout=subprocess.PIPE,
    ).stdout


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Sign one Buttersauce Vault license with an offline OpenSSL Ed25519 PKCS#8 key."
    )
    parser.add_argument("--key", required=True, type=Path)
    parser.add_argument("--license-id", required=True)
    parser.add_argument("--tier", required=True, choices=("Pro", "Team"))
    parser.add_argument("--holder", required=True)
    parser.add_argument("--max-seats", required=True, type=int)
    parser.add_argument("--issued-at", required=True, type=int)
    parser.add_argument("--expires-at", required=True, type=int)
    parser.add_argument(
        "--feature",
        action="append",
        default=[],
        help="License feature string; repeat for multiple features.",
    )
    parser.add_argument("--out", required=True, type=Path)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if args.max_seats < 1:
        raise SystemExit("--max-seats must be at least 1")
    if args.issued_at < 0 or args.expires_at < 0:
        raise SystemExit("timestamps must be non-negative Unix seconds")
    if args.expires_at != 0 and args.expires_at <= args.issued_at:
        raise SystemExit("--expires-at must be zero or after --issued-at")
    if not args.key.is_file():
        raise SystemExit(f"private key does not exist: {args.key}")
    if args.out.exists():
        raise SystemExit(f"refusing to overwrite existing output: {args.out}")
    if b"-----BEGIN ENCRYPTED PRIVATE KEY-----" not in args.key.read_bytes():
        raise SystemExit("private key must be an encrypted PKCS#8 PEM")
    passphrase = getpass.getpass("Enter issuer private-key passphrase: ")
    if not passphrase:
        raise SystemExit("passphrase must not be empty")

    payload = {
        "license_id": args.license_id,
        "tier": args.tier,
        "holder": args.holder,
        "max_seats": args.max_seats,
        "issued_at": args.issued_at,
        "expires_at": args.expires_at,
        "features": args.feature,
    }
    signing_bytes = json.dumps(
        payload, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")

    with tempfile.TemporaryDirectory(prefix="bsv-license-sign-") as temporary:
        temporary_path = Path(temporary)
        payload_path = temporary_path / "payload.json"
        signature_path = temporary_path / "signature.bin"
        public_path = temporary_path / "public.pem"
        payload_path.write_bytes(signing_bytes)

        command(
            [
                "openssl",
                "pkey",
                "-passin",
                "stdin",
                "-in",
                str(args.key),
                "-pubout",
                "-out",
                str(public_path),
            ],
            passphrase,
        )
        command(
            [
                "openssl",
                "pkeyutl",
                "-passin",
                "stdin",
                "-sign",
                "-rawin",
                "-inkey",
                str(args.key),
                "-in",
                str(payload_path),
                "-out",
                str(signature_path),
            ],
            passphrase,
        )
        command(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(public_path),
                "-rawin",
                "-in",
                str(payload_path),
                "-sigfile",
                str(signature_path),
            ]
        )
        signed = {
            **payload,
            "signature_ed25519": signature_path.read_bytes().hex(),
        }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as output:
        json.dump(signed, output, ensure_ascii=False, indent=2)
        output.write("\n")

    print(f"Wrote signed license: {args.out}")


if __name__ == "__main__":
    main()
