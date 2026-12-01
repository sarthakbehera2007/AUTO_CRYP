# Security Model

CryptoAuto runs entirely locally. Inputs and outputs remain on the local filesystem or terminal.

Use AES-GCM for authenticated encryption. CBC and CTR must be paired with an independent authentication mechanism. JWT signatures require explicit allowlisting. Hashes are non-reversible.
