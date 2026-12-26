import base64
import json
import subprocess
import sys

from jwt_forensics import b64url_decode, inspect, parse_token


def make_token(header: dict, payload: dict) -> str:
    def enc(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{enc(header)}.{enc(payload)}.fakesignature"


def test_b64url_decode_handles_missing_padding():
    for s in ("YQ", "YWI", "YWJj"):
        assert len(b64url_decode(s)) == len(s) * 3 // 4


def test_parse_token_structure():
    tok = make_token({"alg": "HS256", "typ": "JWT"}, {"sub": "alice"})
    h, p, _, _ = parse_token(tok)
    assert h["alg"] == "HS256" and p["sub"] == "alice"


def test_rejects_wrong_segment_count():
    try:
        parse_token("only.two")
    except ValueError:
        pass
    else:
        raise AssertionError("2 segments must be rejected")


def test_alg_none_is_critical():
    r = inspect(make_token({"alg": "none"}, {"sub": "admin"}))
    assert any(f.code == "JW001" and f.severity == "critical" for f in r.findings)


def test_hs256_key_confusion_warning():
    r = inspect(make_token({"alg": "HS256"}, {"sub": "u"}))
    assert any(f.code == "JW002" for f in r.findings)


def test_embedded_jwk_and_malicious_kid():
    tok = make_token({"alg": "RS256", "jwk": {"kty": "RSA"}, "kid": "../../etc/passwd"}, {"sub": "u"})
    r = inspect(tok)
    codes = {f.code for f in r.findings}
    assert "JW003" in codes and "JW004" in codes


def test_expired_token_with_explicit_now():
    tok = make_token({"alg": "RS256"}, {"sub": "u", "exp": 1000, "nbf": 500})
    r = inspect(tok, now=2000)
    assert any(f.code == "JW010" for f in r.findings)
    r2 = inspect(tok, now=100)
    assert any(f.code == "JW011" for f in r2.findings)


def test_sensitive_claim_named():
    r = inspect(make_token({"alg": "RS256"}, {"password": "x"}))
    assert any(f.code == "JW020" for f in r.findings)


def test_cli_two_formats_agree(tmp_path):
    tok = make_token({"alg": "none"}, {"sub": "admin", "exp": 1})
    f = tmp_path / "t.jwt"
    f.write_text(tok, encoding="utf-8")
    base = [sys.executable, "-m", "jwt_forensics", str(f), "--now", "2000"]
    txt = subprocess.run(base + ["--format", "text"], capture_output=True, text=True, encoding="utf-8")
    js = subprocess.run(base + ["--format", "json"], capture_output=True, text=True, encoding="utf-8")
    assert txt.returncode == js.returncode == 0
    data = json.loads(js.stdout)
    # every code present in JSON must be visible in the text rendering
    for x in data["findings"]:
        assert x["code"] in txt.stdout
    assert "JW001" in txt.stdout and any(y["code"] == "JW001" for y in data["findings"])

def test_missing_or_invalid_input_exits_two(tmp_path):
    from jwt_forensics.__main__ import main
    assert main([str(tmp_path / 'missing-input')]) == 2


def test_infinite_time_claims_are_reported_not_raised():
    # "1e400" is valid JSON syntax; json.loads turns it into float('inf') and
    # int(inf) raises OverflowError, which must not escape as a traceback.
    def enc(raw: str) -> str:
        return base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")

    header = enc('{"alg":"RS256"}')
    payload = enc('{"sub":"u","exp":1e400,"nbf":1e400,"iat":1e400}')
    tok = header + "." + payload + ".sig"
    report = inspect(tok, now=2000)
    assert any(f.code == "JW010" for f in report.findings)
