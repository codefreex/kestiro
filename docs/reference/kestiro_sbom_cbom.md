# kestiro sbom cbom

List the cryptography the project uses as a CycloneDX 1.6 CBOM

```text
Reads the source for cryptography (hashes, ciphers and their modes, RSA key sizes, elliptic curves,
key agreement, post-quantum algorithms) and writes a CycloneDX 1.6 cryptography bill of materials with
every place each algorithm is used.

Each algorithm is marked weak (broken today: MD5, SHA-1, DES, RC4, ECB mode, short RSA keys), quantum
vulnerable (fine today, breakable by a large quantum computer: RSA, elliptic curves, Diffie-Hellman) or ok.

Usage:
  kestiro sbom cbom [path] [flags]

Examples:
  kestiro sbom cbom -o cbom.json
  kestiro sbom cbom ./services/auth --json

Flags:
  -o, --output string   write the CBOM to this file

Global Flags:
      --budget float     spending cap for this command in USD (default 5)
      --config string    config file (default ~/.kestiro/config.yaml)
      --json             machine-readable output
      --model string     model for this command, as provider:model
      --no-color         plain output
      --no-update        never contact the update server
      --offline          no network except the local model endpoint
      --project string   project folder (default: current folder)
  -v, --verbose count    more logging (-v, -vv)
      --yes              answer yes to confirmations (never skips scope checks)
```

Part of [kestiro sbom](kestiro_sbom.md).
