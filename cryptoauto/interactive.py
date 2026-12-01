from __future__ import annotations

import shlex

from rich.panel import Panel

from cryptoauto.utils.output import console


def interactive_menu() -> None:
    console.print(Panel.fit(
        "CRYPTOAUTO\nOFFLINE CRYPTOGRAPHY TOOLKIT",
        border_style="cyan",
    ))
    menu = (
        "[1] Encoding / Decoding\n[2] Auto Detection\n[3] Recursive Decoder\n"
        "[4] Classical Cipher Analyzer\n[5] XOR Cryptanalysis\n"
        "[6] AES Encryption / Decryption\n[7] JWT Analyzer\n"
        "[8] Hash Analyzer\n[9] File Analyzer\n[10] Recipe Engine\n"
        "[11] Help\n[0] Exit"
    )
    console.print(Panel(menu, title="CryptoAuto"))
    console.print("[dim]Type a CryptoAuto CLI command without 'cryptoauto', or 'exit'.[/dim]")
