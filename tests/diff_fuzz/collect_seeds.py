#!/usr/bin/env python3
"""Collect real DER seeds (certs, CRLs, OCSP responses) from workspace testdata."""
import base64
import hashlib
import os
import re
import subprocess
from pathlib import Path

BASE = Path(__file__).resolve().parent / "seeds"
CERT_DIR = BASE / "certs"
CRL_DIR = BASE / "crls"
OCSP_DIR = BASE / "ocsp"
NC_CA_DIR = BASE / "nc_cas"

for d in (CERT_DIR, CRL_DIR, OCSP_DIR, NC_CA_DIR):
    d.mkdir(parents=True, exist_ok=True)

PEM_RE = re.compile(
    r"-----BEGIN ([A-Z0-9 ]+)-----\s*([A-Za-z0-9+/=\s]+?)-----END \1-----",
    re.MULTILINE,
)

seen: dict[str, set[str]] = {"cert": set(), "crl": set(), "ocsp": set()}


def save_der(kind: str, out_dir: Path, data: bytes, limit: int) -> bool:
    if not data or len(data) > 16384:
        return False
    h = hashlib.sha256(data).hexdigest()[:16]
    if h in seen[kind] or len(seen[kind]) >= limit:
        return False
    seen[kind].add(h)
    (out_dir / f"{h}.der").write_bytes(data)
    return True


def scan_pem_file(path: Path, cert_limit: int, crl_limit: int) -> None:
    try:
        txt = path.read_text(errors="ignore")
    except Exception:
        return
    for m in PEM_RE.finditer(txt):
        label = m.group(1).strip()
        try:
            der = base64.b64decode("".join(m.group(2).split()), validate=False)
        except Exception:
            continue
        if label == "CERTIFICATE":
            save_der("cert", CERT_DIR, der, cert_limit)
            # Also collect NameConstraints CAs separately if OID 2.5.29.30 appears
            if b"\x06\x03\x55\x1d\x1e" in der and len(list(NC_CA_DIR.glob("*.der"))) < 300:
                h = hashlib.sha256(der).hexdigest()[:16]
                (NC_CA_DIR / f"{h}.der").write_bytes(der)
        elif label in ("X509 CRL", "CRL"):
            save_der("crl", CRL_DIR, der, crl_limit)
        elif label == "OCSP RESPONSE":
            save_der("ocsp", OCSP_DIR, der, 500)


def main() -> None:
    # 1. BoringSSL PKI testdata (certs, CRLs, OCSP, NameConstraints!)
    bssl_td = Path("/home/doc/git/sparktls/tests/bogo/_cache/boringssl/pki/testdata")
    if bssl_td.exists():
        for p in sorted(bssl_td.rglob("*")):
            if not p.is_file():
                continue
            suf = p.suffix.lower()
            if suf in (".pem", ".test", ".crt"):
                scan_pem_file(p, cert_limit=600, crl_limit=500)
            elif suf == ".crl":
                data = p.read_bytes()
                if b"-----BEGIN" in data:
                    scan_pem_file(p, cert_limit=600, crl_limit=500)
                else:
                    save_der("crl", CRL_DIR, data, 500)
            elif suf == ".der":
                data = p.read_bytes()
                s = str(p).lower()
                if "ocsp" in s:
                    save_der("ocsp", OCSP_DIR, data, 500)
                elif "crl" in s:
                    save_der("crl", CRL_DIR, data, 300)
                else:
                    save_der("cert", CERT_DIR, data, 600)

    # 2. SPARKTLS tests/certs & x509-limbo generated cases
    for root in (
        Path("/home/doc/git/sparktls/tests/certs"),
        Path("/home/doc/git/sparkx509/tests"),
    ):
        if not root.exists():
            continue
        for p in sorted(root.rglob("*")):
            if not p.is_file():
                continue
            suf = p.suffix.lower()
            if suf in (".pem", ".crt", ".crl"):
                scan_pem_file(p, cert_limit=1200, crl_limit=500)
            elif suf in (".der", ".ocsp"):
                data = p.read_bytes()
                s = str(p).lower()
                if "ocsp" in s or "staple" in s:
                    save_der("ocsp", OCSP_DIR, data, 500)
                elif "crl" in s:
                    save_der("crl", CRL_DIR, data, 500)
                else:
                    save_der("cert", CERT_DIR, data, 1200)

    # 3. Sample diverse certs & CRLs from x509-limbo generated/
    limbo_gen = Path("/home/doc/git/sparktls/tests/x509/generated")
    if limbo_gen.exists():
        dirs = sorted(d for d in limbo_gen.iterdir() if d.is_dir())
        # Prioritize name-constraints, crl, pathlen, eku, critical, policy, san, serial
        priority = [d for d in dirs if any(k in d.name.lower() for k in (
            "nc", "constraint", "crl", "critical", "policy", "san", "uri", "email",
            "ipv6", "pathlen", "eku", "spki", "rsa", "ecdsa", "serial", "time", "cve", "rfc5280"
        ))]
        ordered = priority + [d for d in dirs if d not in set(priority)]
        for d in ordered:
            if len(seen["cert"]) >= 2500 and len(seen["crl"]) >= 600:
                break
            for f in d.iterdir():
                if f.is_file() and f.suffix in (".pem", ".crl", ".der"):
                    if f.suffix == ".der":
                        save_der("cert", CERT_DIR, f.read_bytes(), 2500)
                    else:
                        scan_pem_file(f, cert_limit=2500, crl_limit=600)

    # 4. Extract hex OCSP & CRL fixtures from sparkx509/tests/revocation/smoke_revocation.adb
    # and BoringSSL pki/testdata/ocsp_unittest/
    ocsp_td = bssl_td / "ocsp_unittest"
    if ocsp_td.exists():
        for p in sorted(ocsp_td.glob("*.pem")):
            txt = p.read_text(errors="ignore")
            for m in PEM_RE.finditer(txt):
                label = m.group(1).strip()
                try:
                    der = base64.b64decode("".join(m.group(2).split()), validate=False)
                except Exception:
                    continue
                if "OCSP" in label:
                    save_der("ocsp", OCSP_DIR, der, 500)

    # 5. Also check BoringSSL fuzz corpora (fuzz/cert_corpus, fuzz/crl_corpus, etc.)
    bssl_fuzz = Path("/home/doc/git/sparktls/tests/bogo/_cache/boringssl/fuzz")
    if bssl_fuzz.exists():
        for sub, kind, out_dir, lim in (
            ("cert_corpus", "cert", CERT_DIR, 3500),
            ("pkcs8_corpus", "cert", CERT_DIR, 3500),
            ("crl_getcrlstatusforcert_fuzzer_corpus", "crl", CRL_DIR, 800),
            ("ocsp_parse_ocsp_response_fuzzer_corpus", "ocsp", OCSP_DIR, 800),
            ("decode_client_hello_inner_corpus", "cert", CERT_DIR, 3500),
        ):
            sd = bssl_fuzz / sub
            if sd.exists():
                for p in sorted(sd.iterdir()):
                    if p.is_file():
                        save_der(kind, out_dir, p.read_bytes(), lim)

    print(
        f"Collected seeds: certs={len(list(CERT_DIR.glob('*.der')))}, "
        f"crls={len(list(CRL_DIR.glob('*.der')))}, "
        f"ocsp={len(list(OCSP_DIR.glob('*.der')))}, "
        f"nc_cas={len(list(NC_CA_DIR.glob('*.der')))}"
    )


if __name__ == "__main__":
    main()
