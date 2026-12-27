"""OpenVPN Config Security Auditor — offline auditor.

Analyses only the text you provide, locally, with the Python standard
library. It never connects to any server, never runs the audited software
and needs no credentials. Secret-looking values are redacted from every
finding and the raw input is never stored — only a summary + findings.
"""
import re

SEVERITY_POINTS = {"critical": 20, "high": 12, "medium": 6, "low": 2, "info": 0}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Each rule: id, title, severity, category, kind, key, values, good, fix.
# kind: eq / contains / missing / lt / gt (see _triggered).
RULES = [{'id': 'cipher-weak', 'title': 'Weak data cipher (BF-CBC/DES/RC4/none)', 'severity': 'critical', 'category': 'crypto', 'kind': 'contains', 'key': 'data_cipher', 'values': ['bf-cbc', 'des', 'rc4', 'none'], 'good': 'aes-256-gcm', 'fix': 'Use AES-256-GCM (or ChaCha20-Poly1305) data ciphers only.'}, {'id': 'auth-digest-weak', 'title': 'Weak auth digest (MD5/SHA1/none)', 'severity': 'high', 'category': 'crypto', 'kind': 'eq', 'key': 'auth_digest', 'values': ['md5', 'sha1', 'none'], 'good': 'sha256', 'fix': 'Use SHA256 or stronger for the auth digest.'}, {'id': 'tls-version-old', 'title': 'Old TLS minimum version allowed', 'severity': 'high', 'category': 'crypto', 'kind': 'contains', 'key': 'tls_min_version', 'values': ['1.0', '1.1'], 'good': '1.2', 'fix': 'Set tls-version-min 1.2 or newer.'}, {'id': 'compression-enabled', 'title': 'Compression is enabled (VORACLE risk)', 'severity': 'high', 'category': 'crypto', 'kind': 'eq', 'key': 'compression_enabled', 'values': ['true'], 'good': 'false', 'fix': 'Disable compression (comp-lzo/compress) to avoid VORACLE plaintext recovery.'}, {'id': 'tls-crypt-missing', 'title': 'No tls-crypt / tls-auth key configured', 'severity': 'high', 'category': 'crypto', 'kind': 'missing', 'key': 'tls_crypt_key', 'values': [], 'good': 'ta.key-ref', 'fix': 'Add tls-crypt so unauthenticated packets are dropped early.'}, {'id': 'tls-crypt-v2-off', 'title': 'tls-crypt-v2 (per-client keys) is not used', 'severity': 'medium', 'category': 'crypto', 'kind': 'eq', 'key': 'tls_crypt_v2_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Prefer tls-crypt-v2 so each client has its own wrapped key.'}, {'id': 'static-key-mode', 'title': 'Static-key mode is used (no TLS/PFS)', 'severity': 'critical', 'category': 'crypto', 'kind': 'eq', 'key': 'static_key_mode', 'values': ['true'], 'good': 'false', 'fix': 'Use full TLS mode with certificates; static keys have no forward secrecy.'}, {'id': 'dh-params-weak', 'title': 'DH parameters are smaller than 2048 bits', 'severity': 'high', 'category': 'crypto', 'kind': 'lt', 'key': 'dh_param_bits', 'values': ['2048'], 'good': '3072', 'fix': 'Use ECDH or DH of at least 2048-3072 bits.'}, {'id': 'ecdh-curve-weak', 'title': 'Weak ECDH curve configured', 'severity': 'medium', 'category': 'crypto', 'kind': 'contains', 'key': 'ecdh_curve', 'values': ['secp192', 'prime192'], 'good': 'secp384r1', 'fix': 'Use a strong curve such as secp384r1 or X25519 where supported.'}, {'id': 'renegotiation-long', 'title': 'Key renegotiation interval is over 1 hour', 'severity': 'medium', 'category': 'crypto', 'kind': 'gt', 'key': 'renegotiation_seconds', 'values': ['3600'], 'good': '3600', 'fix': 'Renegotiate keys at least hourly (reneg-sec).'}, {'id': 'ca-key-on-server', 'title': 'CA private key is stored on the VPN server', 'severity': 'critical', 'category': 'certs', 'kind': 'eq', 'key': 'ca_private_key_on_server', 'values': ['true'], 'good': 'false', 'fix': 'Keep the CA key offline; the server only needs its own cert/key.'}, {'id': 'cert-validity-long', 'title': 'Server certificate validity is over 825 days', 'severity': 'medium', 'category': 'certs', 'kind': 'gt', 'key': 'server_cert_validity_days', 'values': ['825'], 'good': '365', 'fix': 'Issue shorter-lived certificates and renew on schedule.'}, {'id': 'crl-missing', 'title': 'No certificate revocation list (CRL) configured', 'severity': 'high', 'category': 'certs', 'kind': 'missing', 'key': 'crl_file', 'values': [], 'good': '/etc/openvpn/crl.pem', 'fix': 'Configure crl-verify so revoked client certs are rejected.'}, {'id': 'crl-check-off', 'title': 'CRL verification is disabled', 'severity': 'high', 'category': 'certs', 'kind': 'eq', 'key': 'crl_verify_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Enable crl-verify and regenerate the CRL on every revocation.'}, {'id': 'ns-cert-type-old', 'title': 'Deprecated ns-cert-type is used instead of remote-cert-tls', 'severity': 'low', 'category': 'certs', 'kind': 'eq', 'key': 'ns_cert_type_used', 'values': ['true'], 'good': 'false', 'fix': 'Replace ns-cert-type with remote-cert-tls server on clients.'}, {'id': 'duplicate-cn', 'title': 'Duplicate common names are allowed (shared certs)', 'severity': 'high', 'category': 'auth', 'kind': 'eq', 'key': 'duplicate_cn_allowed', 'values': ['true'], 'good': 'false', 'fix': 'One certificate per user/device; disable duplicate-cn.'}, {'id': 'password-only-auth', 'title': 'Authentication is username/password only', 'severity': 'high', 'category': 'auth', 'kind': 'eq', 'key': 'auth_method', 'values': ['password-only'], 'good': 'cert+password', 'fix': 'Require client certificates plus password/MFA.'}, {'id': 'mfa-off', 'title': 'MFA is not required for VPN login', 'severity': 'high', 'category': 'auth', 'kind': 'eq', 'key': 'mfa_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Require a second factor for VPN access.'}, {'id': 'auth-plaintext-file', 'title': 'User passwords are checked against a plaintext file', 'severity': 'medium', 'category': 'auth', 'kind': 'eq', 'key': 'auth_via_plaintext_file', 'values': ['true'], 'good': 'false', 'fix': 'Authenticate against a directory/IdP with hashed credentials.'}, {'id': 'inactive-timeout-missing', 'title': 'No idle/inactive disconnect timeout', 'severity': 'medium', 'category': 'auth', 'kind': 'missing', 'key': 'inactive_timeout', 'values': [], 'good': '3600', 'fix': 'Disconnect idle sessions (inactive) so forgotten tunnels do not stay open.'}, {'id': 'management-public', 'title': 'Management interface is publicly exposed', 'severity': 'critical', 'category': 'network', 'kind': 'eq', 'key': 'management_interface_public', 'values': ['true'], 'good': 'false', 'fix': 'Bind the management interface to localhost/private only.'}, {'id': 'management-no-password', 'title': 'Management interface has no password', 'severity': 'high', 'category': 'network', 'kind': 'eq', 'key': 'management_password_set', 'values': ['false'], 'good': 'true', 'fix': 'Set a management password and restrict who can reach it.'}, {'id': 'client-to-client', 'title': 'Client-to-client traffic is allowed', 'severity': 'high', 'category': 'network', 'kind': 'eq', 'key': 'client_to_client_enabled', 'values': ['true'], 'good': 'false', 'fix': 'Disable client-to-client unless users must reach each other via the VPN.'}, {'id': 'dns-leak', 'title': 'DNS leak protection is off', 'severity': 'medium', 'category': 'network', 'kind': 'eq', 'key': 'dns_leak_protection', 'values': ['false'], 'good': 'true', 'fix': 'Push DNS servers and block DNS outside the tunnel.'}, {'id': 'split-tunnel', 'title': 'Split tunnel is on where full tunnel is required', 'severity': 'low', 'category': 'network', 'kind': 'eq', 'key': 'split_tunnel_enabled', 'values': ['true'], 'good': 'false', 'fix': 'Use full tunnel (redirect-gateway) when policy requires all traffic inspected.'}, {'id': 'subnet-overlap', 'title': 'VPN subnet overlaps the office LAN', 'severity': 'low', 'category': 'network', 'kind': 'eq', 'key': 'vpn_subnet_overlaps_lan', 'values': ['true'], 'good': 'false', 'fix': 'Pick a VPN subnet that does not collide with local networks.'}, {'id': 'max-clients-missing', 'title': 'No max-clients limit set', 'severity': 'medium', 'category': 'network', 'kind': 'missing', 'key': 'max_clients', 'values': [], 'good': '100', 'fix': 'Cap max-clients to limit resource exhaustion.'}, {'id': 'client-verify-off', 'title': 'Clients do not verify the server certificate', 'severity': 'high', 'category': 'client', 'kind': 'eq', 'key': 'client_verify_server_cert', 'values': ['false'], 'good': 'true', 'fix': 'Clients must verify the server cert (remote-cert-tls / verify-x509-name).'}, {'id': 'remote-cert-tls-missing', 'title': 'remote-cert-tls is not set on clients', 'severity': 'medium', 'category': 'client', 'kind': 'missing', 'key': 'remote_cert_tls', 'values': [], 'good': 'server', 'fix': 'Set remote-cert-tls server so clients reject non-server certificates.'}, {'id': 'ccd-perms', 'title': 'Client-config-dir is world-writable (777)', 'severity': 'high', 'category': 'operations', 'kind': 'contains', 'key': 'client_config_dir_permissions', 'values': ['777'], 'good': '0750', 'fix': 'Set client-config-dir to 0750; it controls per-client routes.'}, {'id': 'key-file-perms', 'title': 'Private key file is world-readable/writable', 'severity': 'high', 'category': 'operations', 'kind': 'contains', 'key': 'private_key_permissions', 'values': ['777', '644'], 'good': '0600', 'fix': 'Set private keys to 0600 owned by the openvpn user.'}, {'id': 'run-as-root', 'title': 'OpenVPN keeps running as root (no privilege drop)', 'severity': 'high', 'category': 'operations', 'kind': 'eq', 'key': 'run_as_root', 'values': ['true'], 'good': 'false', 'fix': 'Drop privileges with user/group after startup.'}, {'id': 'chroot-off', 'title': 'Chroot jail is not used', 'severity': 'low', 'category': 'operations', 'kind': 'eq', 'key': 'chroot_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Use chroot + persist-key/tun to limit a compromised daemon.'}, {'id': 'script-security-high', 'title': 'script-security is 3 (passwords passed via environment)', 'severity': 'critical', 'category': 'operations', 'kind': 'gt', 'key': 'script_security_level', 'values': ['2'], 'good': '2', 'fix': 'Keep script-security at 2 or lower; level 3 exposes passwords.'}, {'id': 'scripts-writable', 'title': 'Up/down scripts are world-writable', 'severity': 'high', 'category': 'operations', 'kind': 'eq', 'key': 'up_down_scripts_world_writable', 'values': ['true'], 'good': 'false', 'fix': 'Lock down hook scripts; they run with daemon privileges.'}, {'id': 'untrusted-plugins', 'title': 'Untrusted plugins are loaded', 'severity': 'medium', 'category': 'operations', 'kind': 'eq', 'key': 'untrusted_plugins_loaded', 'values': ['true'], 'good': 'false', 'fix': 'Only load reviewed plugins from trusted paths.'}, {'id': 'connection-log-off', 'title': 'Connection logging is off', 'severity': 'high', 'category': 'logging', 'kind': 'eq', 'key': 'connection_logging_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Log connects/disconnects with user and source IP.'}, {'id': 'log-verb-secrets', 'title': 'Log verbosity is high enough to leak secrets', 'severity': 'medium', 'category': 'logging', 'kind': 'gt', 'key': 'log_verb_level', 'values': ['4'], 'good': '3', 'fix': 'Keep verb at 3 or lower in production.'}, {'id': 'status-file-public', 'title': 'Status file is publicly readable', 'severity': 'medium', 'category': 'logging', 'kind': 'eq', 'key': 'status_file_publicly_readable', 'values': ['true'], 'good': 'false', 'fix': 'Restrict the status file; it lists connected users and IPs.'}, {'id': 'version-stale', 'title': 'OpenVPN version is over 180 days old', 'severity': 'low', 'category': 'operations', 'kind': 'gt', 'key': 'openvpn_version_age_days', 'values': ['180'], 'good': '30', 'fix': 'Update OpenVPN regularly for security fixes.'}]

def canon(k):
    return k.strip().strip('"').strip("'").lower().replace("-", "_")


def redact(text):
    """Redact secret-looking values from evidence text."""
    if not text:
        return ""
    out = str(text)
    out = re.sub(
        r"(?i)\b([\w-]*(?:password|passwd|private_?key|preshared_?key|secret|"
        r"cookie|token|api_?key|credential|basic_auth)[\w-]*)\s*[=:]\s*\S+",
        r"\1=[REDACTED]", out)
    out = re.sub(r"[A-Za-z0-9+/]{40,}={0,2}", "[REDACTED]", out)
    return " ".join(out.split())[:220]


def parse(text):
    """Parse 'key = value' / 'key: value' / 'key value' lines into a dict."""
    data = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            continue
        line = line.split(" #", 1)[0].split(" ;", 1)[0].strip()
        if "=" in line:
            k, v = line.split("=", 1)
        elif ":" in line and "://" not in line:
            k, v = line.split(":", 1)
        else:
            parts = line.split(None, 1)
            k = parts[0]
            v = parts[1] if len(parts) > 1 else ""
        k = canon(k)
        v = v.strip().strip(",").strip('"').strip("'")
        if k:
            data.setdefault(k, []).append(v)
    return data


def _num(v):
    m = re.search(r"-?\d+(\.\d+)?", str(v).replace(",", ""))
    return float(m.group()) if m else None


def _triggered(rule, data):
    vals = data.get(canon(rule["key"]), [])
    kind = rule["kind"]
    targets = [str(t).lower() for t in rule["values"]]
    if kind == "missing":
        return not vals
    if kind == "missing_or_empty":
        return (not vals) or all(not v.strip() for v in vals)
    if kind == "present":
        return bool(vals)
    if kind == "duplicate":
        return len(vals) > 1
    if not vals:
        return False
    low = [v.lower().strip().strip('"').strip("'") for v in vals]
    if kind == "eq":
        return any(v in targets for v in low)
    if kind == "contains":
        return any(t in v for v in low for t in targets)
    if kind == "notin_contains":
        return not any(t in v for v in low for t in targets)
    if kind in ("lt", "gt"):
        lim = float(targets[0])
        for v in vals:
            n = _num(v)
            if n is None:
                continue
            if kind == "lt" and n < lim:
                return True
            if kind == "gt" and n > lim:
                return True
        return False
    return False


def audit_text(text, name="Audit"):
    """Audit config/posture text and return score, grade and findings."""
    text = text or ""
    data = parse(text)
    findings = []
    for rule in RULES:
        if _triggered(rule, data):
            vals = data.get(canon(rule["key"]), [])
            ev = f"{rule['key']}={vals[0]}" if vals else f"{rule['key']} is missing"
            findings.append({"id": rule["id"], "title": rule["title"],
                             "severity": rule["severity"], "category": rule["category"],
                             "fix": rule["fix"], "evidence": redact(ev)})
    if not text.strip():
        findings.append({"id": "empty-input", "title": "Empty input", "severity": "info",
                         "category": "input",
                         "fix": "Paste a config / answers to audit.", "evidence": ""})
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"]))
    score = max(0, 100 - sum(SEVERITY_POINTS[f["severity"]] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    cats = {}
    for rule in RULES:
        cats.setdefault(rule["category"], {"total": 0, "failed": 0})
    for rule in RULES:
        cats[rule["category"]]["total"] += 1
    for f in findings:
        if f["category"] in cats:
            cats[f["category"]]["failed"] += 1
    for c in cats.values():
        c["score"] = round(100 * (c["total"] - c["failed"]) / c["total"]) if c["total"] else 100
    return {"name": name or "Audit", "score": score, "grade": grade,
            "findings": findings, "categories": cats,
            "summary": {"keys_found": len(data), "rules_checked": len(RULES),
                        "findings": len(findings)}}
