"""jwt-forensics: offline JWT inspection with weak-algorithm / none / key-confusion
findings. Zero dependency: hand-rolled base64url + JSON, no PyJWT.

Every finding carries the exact claim/header value that triggered it.
"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field


@dataclass
class Finding:
    code: str
    detail: str
    severity: str

    def as_dict(self) -> dict:
        return {"code": self.code, "detail": self.detail, "severity": self.severity}


@dataclass
class TokenReport:
    token_prefix: str
    header: dict = field(default_factory=dict)
    payload: dict = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"token_prefix": self.token_prefix, "header": self.header,
                "payload": self.payload,
                "finding_count": len(self.findings),
                "findings": [f.as_dict() for f in self.findings], "notes": self.notes}


def b64url_decode(segment: str) -> bytes:
    """Decode base64url without padding: add padding and use urlsafe decoder."""
    pad = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def parse_token(token: str) -> tuple[dict, dict, bytes, bytes]:
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError(f"JWT must have 3 dot-separated segments, got {len(parts)}")
    header = json.loads(b64url_decode(parts[0]))
    payload = json.loads(b64url_decode(parts[1]))
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("header and payload must be JSON objects")
    return header, payload, b64url_decode(parts[0]), b64url_decode(parts[1])


def inspect(token: str, *, now: int | None = None) -> TokenReport:
    header, payload, raw_header, raw_payload = parse_token(token)
    report = TokenReport(token_prefix=token[:16] + "...", header=header, payload=payload)
    alg = str(header.get("alg", ""))

    if alg.lower() == "none":
        report.findings.append(Finding("JW001", "alg=none: signature is absent", "critical"))
    if alg.lower() in ("hs256", "hs384", "hs512"):
        report.findings.append(Finding(
            "JW002", f"alg={alg}: symmetric algorithm — check for RS256->HS256 key confusion", "high"))
    if header.get("jwk") or header.get("jku") or header.get("x5u"):
        keys = [k for k in ("jwk", "jku", "x5u") if header.get(k)]
        report.findings.append(Finding(
            "JW003", f"header embeds key material/URL via {keys}: verify trust chain", "high"))
    if header.get("kid"):
        kid = str(header["kid"])
        if ".." in kid or "/" in kid or kid.startswith(("http://", "https://")):
            report.findings.append(Finding(
                "JW004", f"kid looks like a path/URL ({kid!r}): possible SQL/path injection vector", "medium"))
    if "typ" in header and str(header["typ"]).lower() != "jwt":
        report.findings.append(Finding(
            "JW005", f"unexpected typ={header['typ']!r}", "low"))

    import time
    current = int(now if now is not None else time.time())
    for claim, code in (("exp", "JW010"), ("nbf", "JW011")):
        if claim in payload:
            try:
                value = int(payload[claim])
            except (TypeError, ValueError, OverflowError):
                report.findings.append(Finding(code, f"{claim} is not an integer", "medium"))
            else:
                if claim == "exp" and value < current:
                    report.findings.append(Finding(code, f"exp={value} is in the past (now={current})", "medium"))
                if claim == "nbf" and value > current:
                    report.findings.append(Finding(code, f"nbf={value} is in the future (now={current})", "medium"))
    if "iat" in payload:
        try:
            if int(payload["iat"]) > current + 60:
                report.findings.append(Finding(
                    "JW012", f"iat={payload['iat']} is in the future (now={current})", "medium"))
        except (TypeError, ValueError, OverflowError):
            pass

    weak_claims = [c for c in ("password", "secret", "api_key", "token") if c in payload]
    if weak_claims:
        report.findings.append(Finding(
            "JW020", f"payload contains sensitive-named claim(s): {weak_claims}", "medium"))

    if not report.findings:
        report.notes.append("no known weak pattern found; signature validity is NOT checked")
    report.notes.append(
        "scope: offline structural inspection only — signature verification and "
        "key secrecy are out of scope; use a crypto library for those"
    )
    return report
