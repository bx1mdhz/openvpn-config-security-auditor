# OpenVPN Config Security Auditor

Offline OpenVPN config auditor: data cipher/auth digest, TLS and compression, certificates/CRL, MFA, management interface, client-to-client, scripts and logging.

By **KADIM Mohamed**. Defensive/offline only: it analyses text you provide
from your own systems, never connects to any server, needs no credentials,
redacts secret-looking values, and never stores the raw input.

![KADIM Mohamed](static/signature.svg)

## Run the web UI (port 3131)

```bash
pip install -r requirements.txt
python app.py          # http://127.0.0.1:3131
```

## CLI

```bash
python cli.py --demo good
python cli.py --demo bad
python cli.py --demo mixed
python cli.py --file my-config.txt --out report.md
python cli.py --text "compression_enabled = true" --no-save
python cli.py --list
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Checks (40)

- [critical] Weak data cipher (BF-CBC/DES/RC4/none) (crypto)
- [high] Weak auth digest (MD5/SHA1/none) (crypto)
- [high] Old TLS minimum version allowed (crypto)
- [high] Compression is enabled (VORACLE risk) (crypto)
- [high] No tls-crypt / tls-auth key configured (crypto)
- [medium] tls-crypt-v2 (per-client keys) is not used (crypto)
- [critical] Static-key mode is used (no TLS/PFS) (crypto)
- [high] DH parameters are smaller than 2048 bits (crypto)
- [medium] Weak ECDH curve configured (crypto)
- [medium] Key renegotiation interval is over 1 hour (crypto)
- [critical] CA private key is stored on the VPN server (certs)
- [medium] Server certificate validity is over 825 days (certs)
- [high] No certificate revocation list (CRL) configured (certs)
- [high] CRL verification is disabled (certs)
- [low] Deprecated ns-cert-type is used instead of remote-cert-tls (certs)
- [high] Duplicate common names are allowed (shared certs) (auth)
- [high] Authentication is username/password only (auth)
- [high] MFA is not required for VPN login (auth)
- [medium] User passwords are checked against a plaintext file (auth)
- [medium] No idle/inactive disconnect timeout (auth)
- [critical] Management interface is publicly exposed (network)
- [high] Management interface has no password (network)
- [high] Client-to-client traffic is allowed (network)
- [medium] DNS leak protection is off (network)
- [low] Split tunnel is on where full tunnel is required (network)
- [low] VPN subnet overlaps the office LAN (network)
- [medium] No max-clients limit set (network)
- [high] Clients do not verify the server certificate (client)
- [medium] remote-cert-tls is not set on clients (client)
- [high] Client-config-dir is world-writable (777) (operations)
- [high] Private key file is world-readable/writable (operations)
- [high] OpenVPN keeps running as root (no privilege drop) (operations)
- [low] Chroot jail is not used (operations)
- [critical] script-security is 3 (passwords passed via environment) (operations)
- [high] Up/down scripts are world-writable (operations)
- [medium] Untrusted plugins are loaded (operations)
- [high] Connection logging is off (logging)
- [medium] Log verbosity is high enough to leak secrets (logging)
- [medium] Status file is publicly readable (logging)
- [low] OpenVPN version is over 180 days old (operations)

## License

MIT — see [LICENSE](LICENSE).
