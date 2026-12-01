from __future__ import annotations

import argparse
import base64
import json
import shlex
import sys
from pathlib import Path

from cryptoauto import __version__
from cryptoauto.core.detector import detect
from cryptoauto.core.file_handler import read_input, read_stdin_if_empty, write_output
from cryptoauto.core.recipe_engine import RecipeEngine
from cryptoauto.core.recursive import recursive_decode
from cryptoauto.modules.encoding.encoding import EncodingEngine, EncodingError
from cryptoauto.modules.classical.classical import Caesar, Vigenere, Atbash, Affine, RailFence, frequency
from cryptoauto.modules.xor.xor import xor_bytes, single_byte_candidates, repeating_xor
from cryptoauto.modules.crypto.aes import generate_key, aes_encrypt, aes_decrypt
from cryptoauto.modules.jwt.jwt import inspect_jwt, verify_jwt
from cryptoauto.modules.hashing.hashing import hash_text, hash_file, identify_digest, verify_hash
from cryptoauto.modules.file_analysis.file_analysis import analyze_file
from cryptoauto.utils.output import console, error, ok, warn, candidate_table, panel


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cryptoauto", description="Offline cryptography and encoding toolkit")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-q", "--quiet", action="store_true")
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="command")

    enc = sub.add_parser("encode")
    enc.add_argument("format")
    enc.add_argument("text", nargs="?")
    enc.add_argument("-f", "--file")
    enc.add_argument("-o", "--output")

    dec = sub.add_parser("decode")
    dec.add_argument("format")
    dec.add_argument("text", nargs="?")
    dec.add_argument("-f", "--file")
    dec.add_argument("-o", "--output")

    auto = sub.add_parser("auto")
    auto.add_argument("text", nargs="?")
    auto.add_argument("-f", "--file")
    auto.add_argument("-o", "--output")
    auto.add_argument("--recursive", action="store_true")

    detect_parser = sub.add_parser("detect")
    detect_parser.add_argument("text", nargs="?")
    detect_parser.add_argument("-f", "--file")

    caesar = sub.add_parser("caesar")
    caesar.add_argument("text", nargs="?")
    caesar.add_argument("-f", "--file")
    caesar.add_argument("--shift", type=int)
    caesar.add_argument("--auto", action="store_true")
    caesar.add_argument("-o", "--output")

    vig = sub.add_parser("vigenere")
    vig.add_argument("action", choices=["encrypt", "decrypt"])
    vig.add_argument("text", nargs="?")
    vig.add_argument("--key", required=True)
    vig.add_argument("-f", "--file")
    vig.add_argument("-o", "--output")

    atbash = sub.add_parser("atbash")
    atbash.add_argument("text", nargs="?")
    atbash.add_argument("-f", "--file")
    atbash.add_argument("-o", "--output")

    freq = sub.add_parser("frequency")
    freq.add_argument("text", nargs="?")
    freq.add_argument("-f", "--file")

    xor = sub.add_parser("xor")
    xor.add_argument("action", choices=["single", "repeating", "encrypt", "decrypt"])
    xor.add_argument("-f", "--file")
    xor.add_argument("--hex")
    xor.add_argument("--key")
    xor.add_argument("-o", "--output")

    aes = sub.add_parser("aes")
    aes.add_argument("action", choices=["keygen", "encrypt", "decrypt"])
    aes.add_argument("--size", type=int, default=256)
    aes.add_argument("--output")
    aes.add_argument("--mode", default="GCM")
    aes.add_argument("--key-file")
    aes.add_argument("--input")

    jwt = sub.add_parser("jwt")
    jwt.add_argument("action", choices=["inspect", "verify"])
    jwt.add_argument("token", nargs="?")
    jwt.add_argument("-f", "--file")
    jwt.add_argument("--key-file")
    jwt.add_argument("--algorithms", default="")

    hasher = sub.add_parser("hash")
    hasher.add_argument("action", choices=["identify", "generate", "file", "verify"])
    hasher.add_argument("value", nargs="?")
    hasher.add_argument("text", nargs="?")
    hasher.add_argument("--algorithm", default="sha256")
    hasher.add_argument("--expected")

    file_parser = sub.add_parser("file")
    file_parser.add_argument("path")

    recipe = sub.add_parser("recipe")
    recipe.add_argument("--input")
    recipe.add_argument("-f", "--file")
    recipe.add_argument("--operations", default="")
    recipe.add_argument("--save")
    recipe.add_argument("--load")
    recipe.add_argument("-o", "--output")

    sub.add_parser("interactive")
    return parser


def stdin_text() -> str | None:
    if sys.stdin.isatty():
        return None
    return sys.stdin.read().strip() or None


def get_input(text: str | None, file: str | None) -> bytes:
    if file:
        return read_input(file=file)
    if text is not None:
        return read_input(text=text)
    piped = stdin_text()
    if piped is not None:
        return read_input(text=piped)
    raise ValueError("provide text, -f/--file, or piped input")


def render_bytes(data: bytes, output: str | None = None) -> None:
    if output:
        write_output(data, output)
        ok(f"wrote {len(data)} bytes to {output}")
        return
    try:
        text = data.decode("utf-8")
        console.print(text, end="" if text.endswith("\n") else "\n")
    except UnicodeDecodeError:
        console.print(data.hex(" "), end="\n")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0
    try:
        if args.command in ("encode", "decode"):
            data = get_input(args.text, args.file)
            engine = EncodingEngine()
            result = engine.encode(args.format, data) if args.command == "encode" else engine.decode(args.format, data)
            render_bytes(result, args.output)

        elif args.command in ("detect", "auto"):
            data = get_input(args.text, args.file)
            candidates = detect(data)
            candidate_table("Detected formats", ("Format", "Confidence", "Evidence"),
                            [(c["format"], c["confidence"], c["evidence"]) for c in candidates])
            if args.command == "auto":
                if args.recursive:
                    result = recursive_decode(data)
                    panel("Transformation chain", " -> ".join(result["chain"]) or "none")
                    render_bytes(result["decoded"], args.output)
                    for warning in result["warnings"]:
                        warn(warning)
                else:
                    best = candidates[0]
                    engine = EncodingEngine()
                    try:
                        decoded = engine.decode(best["format"].lower(), data)
                        render_bytes(decoded, args.output)
                    except EncodingError as exc:
                        warn(str(exc))

        elif args.command == "caesar":
            data = get_input(args.text, args.file)
            text = data.decode("utf-8")
            if args.shift is not None:
                render_bytes(Caesar.decrypt(text, args.shift).encode("utf-8"), args.output)
            else:
                rows = [(rank, shift, plain) for rank, shift, plain in Caesar.candidates(text)]
                candidate_table("Caesar candidates", ("Score", "Shift", "Plaintext"), rows)

        elif args.command == "vigenere":
            data = get_input(args.text, args.file)
            text = data.decode("utf-8")
            decrypt = args.action == "decrypt"
            render_bytes(Vigenere.transform(text, args.key, decrypt).encode("utf-8"), args.output)

        elif args.command == "atbash":
            data = get_input(args.text, args.file)
            render_bytes(Atbash.transform(data.decode("utf-8")).encode("utf-8"), args.output)

        elif args.command == "frequency":
            data = get_input(args.text, args.file)
            candidate_table("Character frequency", ("Character", "Count"),
                            [(key, value) for key, value in frequency(data.decode("utf-8")).items()])

        elif args.command == "xor":
            if args.hex:
                data = bytes.fromhex(args.hex)
            else:
                data = get_input(None, args.file)
            if args.action == "single":
                candidates = single_byte_candidates(data)
                candidate_table("Single-byte XOR candidates", ("Score", "Key (hex)", "Preview"),
                                [(round(score, 2), f"{key:02x}", plain[:100]) for score, key, plain in candidates])
            else:
                if not args.key:
                    raise ValueError("XOR key is required")
                result = xor_bytes(data, args.key.encode("utf-8"))
                render_bytes(result, args.output)

        elif args.command == "aes":
            if args.action == "keygen":
                key = generate_key(args.size)
                if args.output:
                    write_output(key, args.output)
                    ok(f"generated {args.size}-bit AES key: {args.output}")
                else:
                    console.print(key.hex())
            else:
                if not args.key_file:
                    raise ValueError("--key-file is required")
                key = Path(args.key_file).read_bytes()
                if args.input:
                    data = Path(args.input).read_bytes()
                else:
                    piped = stdin_text()
                    data = read_input(text=piped) if piped is not None else get_input(None, None)
                if args.action == "encrypt":
                    result = aes_encrypt(data, key, args.mode)
                    if args.output:
                        write_output(result, args.output)
                    else:
                        console.print(result.hex())
                else:
                    result = aes_decrypt(data, key, args.mode)
                    if args.output:
                        write_output(result, args.output)
                    else:
                        render_bytes(result)
                if args.mode.upper() in ("CBC", "CTR"):
                    warn("CBC and CTR do not provide authentication. Use GCM or add a separate MAC.")

        elif args.command == "jwt":
            if args.file:
                token = Path(args.file).read_text(encoding="utf-8").strip()
            elif args.token:
                token = args.token
            else:
                token = stdin_text() or ""
            if args.action == "inspect":
                result = inspect_jwt(token)
                panel("Decoded JWT (untrusted)", json.dumps(result, indent=2))
            else:
                if not args.key_file:
                    raise ValueError("--key-file is required for JWT verification")
                key = Path(args.key_file).read_bytes()
                algorithms = [item.strip() for item in args.algorithms.split(",") if item.strip()]
                if not algorithms:
                    raise ValueError("provide an explicit --algorithms allowlist")
                verify_jwt(token, key, algorithms)
                ok("JWT signature verified")

        elif args.command == "hash":
            if args.action == "identify":
                for candidate in identify_digest(args.value or ""):
                    console.print(candidate)
            elif args.action == "generate":
                algorithm = args.value or args.algorithm
                if args.text is not None:
                    data = args.text.encode("utf-8")
                else:
                    data = get_input(None, None)
                console.print(hash_text(algorithm, data))
            elif args.action == "file":
                console.print(hash_file(args.value or "", args.algorithm))
            elif args.action == "verify":
                if not args.expected:
                    raise ValueError("--expected is required")
                if verify_hash(args.value or "", args.expected, args.algorithm):
                    ok("hash matches")
                else:
                    error("hash mismatch")
                    return 2

        elif args.command == "file":
            panel("File analysis", json.dumps(analyze_file(args.path), indent=2))

        elif args.command == "recipe":
            engine = RecipeEngine()
            operations = []
            if args.load:
                operations = engine.load(args.load)
            elif args.operations:
                operations = [item.strip() for item in args.operations.split(",") if item.strip()]
            if args.save:
                target = engine.save(args.save, operations)
                ok(f"saved recipe to {target}")
            if args.file:
                data = read_input(file=args.file)
            elif args.input and Path(args.input).is_file():
                data = read_input(file=args.input)
            else:
                data = get_input(args.input, None)
            if operations:
                result = engine.run(data, operations)
                render_bytes(result, args.output)
                if args.verbose:
                    console.print(json.dumps(engine.history, indent=2))

        elif args.command == "interactive":
            from cryptoauto.interactive import interactive_menu
            interactive_menu()
            while True:
                try:
                    command = console.input("[bold cyan]cryptoauto >[/bold cyan] ").strip()
                except EOFError:
                    break
                if command.lower() in ("exit", "quit", "0"):
                    break
                if not command:
                    continue
                if command == "11" or command.lower() == "help":
                    parser.print_help()
                elif command in ("1", "2", "3", "4", "5", "6", "7", "8", "9", "10"):
                    warn("Use the direct CLI command for operations; menu option number accepted.")
                else:
                    try:
                        main(shlex.split(command))
                    except SystemExit:
                        pass
        return 0
    except (ValueError, EncodingError, OSError, UnicodeDecodeError) as exc:
        if not args.quiet:
            error(str(exc))
        return 2
