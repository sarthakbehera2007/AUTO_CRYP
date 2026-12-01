# CryptoAuto

CryptoAuto is a production-focused, offline-first toolkit for encoding, decoding, file analysis, classical cryptanalysis, XOR analysis, AES encryption, JWT inspection, hashing, and saved transformation recipes.

## Features

- Base64, Base32, Base58, Base85, hex, binary, ASCII, UTF-8/16, Unicode escape, URL, HTML, Punycode, Morse, and ROT13
- GZIP, ZLIB, and single-file ZIP operations
- Format detection and bounded recursive decoding
- Caesar, Vigenere, Atbash, Affine, Rail Fence, frequency analysis
- Single-byte and repeating-key XOR analysis
- AES-GCM, AES-CBC, and AES-CTR with versioned local file containers
- JWT decoding and allowlisted signature verification
- MD5, SHA family, SHA3, BLAKE2, digest identification, and file verification
- Interactive terminal menu and direct CLI commands

## Installation

### Linux

```bash
git clone https://github.com/USERNAME/CryptoAuto.git
cd CryptoAuto
chmod +x install.sh
./install.sh
source .venv/bin/activate
cryptoauto --help
cryptoauto --version
```

Initial dependency installation requires internet access or a prepared wheelhouse. Normal runtime performs no network requests.

### Kali Linux / Debian / Ubuntu

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip
cd CryptoAuto
./install.sh
source .venv/bin/activate
```

### Python package

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
cryptoauto --help
```

### Downloaded ZIP

```bash
unzip CryptoAuto.zip
cd CryptoAuto
python3 -m venv .venv
source .venv/bin/activate
pip install .
```

### Windows compatibility

CryptoAuto supports Windows 10/11 when Python 3.10+ and a virtual environment are used:

```powershell
py -3 -m venv .venv
.venv\Scripts\Activate.ps1
pip install .
cryptoauto --help
```

## CLI examples

```bash
cryptoauto encode base64 "Hello World"
cryptoauto decode base64 "SGVsbG8gV29ybGQ="
cryptoauto decode hex "48656c6c6f"
cryptoauto decode binary "01001000 01101001"
cryptoauto decode url "Hello%20World"

cryptoauto detect "48656c6c6f"
cryptoauto detect -f sample.bin
cryptoauto auto -f nested.txt --recursive

cryptoauto caesar "Khoor" --shift 3
cryptoauto caesar "Khoor" --auto
cryptoauto vigenere decrypt --key SECRET -f cipher.txt
cryptoauto atbash "Svool"
cryptoauto frequency -f cipher.txt

cryptoauto xor single -f data.bin
cryptoauto xor repeating --key SECRET -f data.bin
cryptoauto aes keygen --size 256 --output aes.key
cryptoauto aes encrypt --mode GCM --key-file aes.key --input plain.txt --output encrypted.bin
cryptoauto aes decrypt --mode GCM --key-file aes.key --input encrypted.bin --output recovered.txt

cryptoauto jwt inspect -f token.txt
cryptoauto jwt verify -f token.txt --key-file public.pem --algorithms RS256

cryptoauto hash identify aaaa
cryptoauto hash generate sha256 "Hello"
cryptoauto hash file sample.zip --algorithm sha256
cryptoauto hash verify sample.zip --expected EXPECTED_HASH --algorithm sha256

cryptoauto file sample.bin
cryptoauto recipe --input encoded.txt --operations "base64,hex,url"
cryptoauto interactive
```

Pipe input is supported:

```bash
printf 'SGVsbG8=' | cryptoauto decode base64
cat sample.bin | cryptoauto detect
```

Use `-o` to write binary or text output; CryptoAuto refuses to overwrite an existing output file.

## Example terminal output

```text
Detected formats
┏━━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Format    ┃ Confidence ┃ Evidence                                 ┃
┡━━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ hex       │ 95.0       │ Even-length hexadecimal character seq.   │
└───────────┴────────────┴──────────────────────────────────────────┘
Hello
```

## Security and limitations

- GCM is authenticated encryption. CBC and CTR are not authenticated and require a separate integrity mechanism.
- AES-GCM never uses a caller-provided nonce by default; a fresh random nonce is generated for each encrypted file.
- JWT verification requires an explicit algorithm allowlist and matching key type. Decoded payloads are untrusted.
- Hash digest identification is probabilistic. Hashing cannot be reversed.
- XOR and Caesar candidate rankings are heuristic and must not be treated as proof.
- Recursive decoding is limited to 64 MiB input and eight transformations.

## Testing

```bash
pytest -q
python -m compileall -q cryptoauto
```

## Offline architecture

All normal operations use local Python libraries and the local filesystem. CryptoAuto contains no HTTP clients, analytics, telemetry, remote decoders, or upload code.

## Uninstallation

```bash
./uninstall.sh
```

## License

MIT. See [LICENSE](LICENSE).
