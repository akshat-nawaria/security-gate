"""Every provider rule against its own examples, plus the offline validators."""

from __future__ import annotations

import base64
import json
import time
import zlib

import pytest
from secrets_helpers import ids, scan

from scanner.engine.secrets import validators as v
from scanner.engine.secrets.model import MatchContext, SecretRule, fake
from scanner.engine.secrets.rules import RULES, RULES_BY_ID
from scanner.shared.redact import mask


def _path_for(rule_id: str) -> str:
    return {"secrets.netrc.password": ".netrc", "secrets.pypirc.password": ".pypirc",
            "secrets.npm.authtoken": ".npmrc", "secrets.docker.registry_auth": ".docker/config.json"}.get(
        rule_id, "src/app.py")


def test_there_are_at_least_40_provider_rules_with_unique_ids() -> None:
    assert len(RULES) >= 40
    assert len({r.id for r in RULES}) == len(RULES)
    assert all(r.keywords and all(k == k.lower() for k in r.keywords) for r in RULES)
    assert all(r.positives for r in RULES), "every rule needs at least one positive example"


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_rule_positives_match(rule: SecretRule) -> None:
    for line in rule.positives:
        found = scan(line, path=_path_for(rule.id))
        assert rule.id in ids(found), (rule.id, ids(found))


@pytest.mark.parametrize("rule", [r for r in RULES if r.negatives], ids=lambda r: r.id)
def test_rule_negatives_do_not_match(rule: SecretRule) -> None:
    for line in rule.negatives:
        assert rule.id not in ids(scan(line, path=_path_for(rule.id)))


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_evidence_never_contains_the_value(rule: SecretRule) -> None:
    for line in rule.positives:
        m = rule.pattern.search(line)
        assert m is not None
        value = m.group(rule.group)
        middle = value[len(value) // 4: -len(value) // 4]  # the part a mask must always hide
        for f in scan(line, path=_path_for(rule.id)):
            assert value not in f.evidence and middle not in f.evidence, (rule.id, f.evidence)


# ---------------------------------------------------------------- GitHub checksum


def test_base62_padding_and_alphabet() -> None:
    assert v.base62(0, 6) == "000000"
    assert v.base62(61, 1) == "z"
    assert v.base62(62, 2) == "10"
    assert v.base62(0xFFFFFFFF, 6) == "4gfFC3"  # max CRC32 fits in 6 base62 digits


def test_github_checksum_valid_and_invalid() -> None:
    body = fake("", 30)
    good = "ghp_" + body + v.base62(zlib.crc32(body.encode()), 6)
    bad = good[:-1] + ("A" if good[-1] != "A" else "B")
    assert v.github_checksum_ok(good)
    assert not v.github_checksum_ok(bad)
    (f_good,) = scan(f"t = '{good}'")
    (f_bad,) = scan(f"t = '{bad}'")
    assert f_good.confidence == "high" and "checksum-valid" in f_good.tags
    # a mismatch never drops the finding (the construction is not confirmed against a real token)
    assert f_bad.confidence == "medium" and f_bad.severity == "high"


def test_github_installation_token_is_medium() -> None:
    (f,) = scan(f"t = '{fake('ghs_', 36)}'")
    assert f.severity == "medium" and "installation" in f.title


# ---------------------------------------------------------------- JWTs


def _jwt(claims: dict[str, object]) -> str:
    def b64(d: dict[str, object]) -> str:
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{b64({'alg': 'HS256', 'typ': 'JWT'})}.{b64(claims)}.{fake('', 43, 'abcdefghijklmnopqrstuvwxyz0123456789')}"


def test_supabase_anon_is_public_info_and_service_role_is_critical() -> None:
    anon = _jwt({"iss": "supabase", "role": "anon", "ref": "abcdefghijklmnop"})
    service = _jwt({"iss": "supabase", "role": "service_role", "ref": "abcdefghijklmnop"})
    (fa,) = scan(f"const SUPABASE_ANON = '{anon}'", "web/src/supa.ts", language="typescript", browser=True)
    assert fa.severity == "info" and "public-by-design" in fa.tags and not fa.blocking
    (fs,) = scan(f"key = '{service}'")
    assert fs.severity == "critical" and "service-role" in fs.title
    assert "role=service_role" in fs.evidence


def test_expired_and_generic_jwts() -> None:
    expired = _jwt({"sub": "1", "exp": int(time.time()) - 3600})
    (f,) = scan(f"tok = '{expired}'")
    assert f.severity == "low" and "expired" in f.tags
    live = _jwt({"sub": "1", "exp": int(time.time()) + 3600})
    (g,) = scan(f"tok = '{live}'")
    assert g.severity == "medium"


def test_not_really_a_jwt_is_dropped() -> None:
    junk = "eyJhbGciOiJub25lIn0x.eyJ" + "!" * 5 + "abcdefghijk.abcdefghijklmn"
    assert "secrets.supabase.jwt" not in ids(scan(f"x = '{junk}'"))
    assert v.jwt_claims("eyJabc.eyJdef.ghi") is None


# ---------------------------------------------------------------- URLs


@pytest.mark.parametrize(("url", "expected"), [
    ("postgres://app:" + fake("", 18) + "@db.prod.aws.com/app", "high"),
    ("postgres://postgres:postgres@db:5432/app", "low"),
    ("mysql://root:" + fake("", 12) + "@localhost/x", "low"),
    ("redis://:" + fake("", 20) + "@cache.internal:6379", "low"),
    ("mongodb://u:${MONGO_PASSWORD}@mongo.prod.com/x", None),
    ("https://user:<token>@github.com/x.git", None),
    ("postgres://user:password@prod.db.com/x", None),
])
def test_connection_urls(url: str, expected: str | None) -> None:
    found = [f for f in scan(f"URL = '{url}'") if f.rule_id == "secrets.url.credentials"]
    if expected is None:
        assert not found
    else:
        assert found and found[0].severity == expected
        assert ":****@" in found[0].evidence


# ---------------------------------------------------------------- context-sensitive providers


def test_stripe_test_key_is_low_and_clerk_is_named() -> None:
    (t,) = scan(f"k = '{fake('sk_test_', 24)}'")
    assert t.severity == "low" and "test-mode" in t.title
    (c,) = scan(f"CLERK_SECRET_KEY = '{fake('sk_live_', 40)}'  # clerk")
    assert c.title.startswith("Clerk")


def test_razorpay_id_is_public_but_secret_is_critical() -> None:
    found = scan(f"RAZORPAY_KEY_ID={fake('rzp_live_', 14)}\nRAZORPAY_KEY_SECRET={fake('', 24)}\n", ".env",
                 role="secret_file", language="env")
    by = {f.rule_id: f for f in found}
    assert by["secrets.razorpay.key_id"].severity == "info"
    assert by["secrets.razorpay.key_secret"].severity == "critical"


def test_encrypted_pem_is_medium_and_placeholder_pem_is_ignored() -> None:
    body = fake("", 64, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
    enc = f"-----BEGIN ENCRYPTED PRIVATE KEY-----\n{body}\n{body}\n-----END ENCRYPTED PRIVATE KEY-----"
    (f,) = scan(enc, "certs/k.pem", role="config", language="other")
    assert f.severity == "medium"
    assert not scan("-----BEGIN PRIVATE KEY-----\n<your key here>\n-----END PRIVATE KEY-----", "README.md",
                    role="docs", language="markdown")


def test_pem_inside_json_with_escaped_newlines() -> None:
    body = fake("MIIE", 120, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
    sa = json.dumps({"type": "service_account", "private_key": f"-----BEGIN PRIVATE KEY-----\n{body}\n"
                     "-----END PRIVATE KEY-----\n", "client_email": "x@y.iam.gserviceaccount.com"})
    found = scan(sa, "keys/sa.json", role="config", language="json")
    assert ids(found) == ["secrets.gcp.service_account"]
    assert found[0].severity == "critical" and body[10:30] not in found[0].evidence


def test_aws_key_id_and_secret_in_one_file_are_one_finding() -> None:
    kid = fake("AKIA", 16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
    found = scan(f"aws_access_key_id = {kid}\naws_secret_access_key = {fake('', 40)}\n", "deploy/credentials",
                 role="secret_file", language="other")
    assert "secrets.aws.access_key_id" not in ids(found)
    assert "secrets.aws.secret_access_key" in ids(found)


def test_masking_helpers() -> None:
    assert mask("short") == "**** (5 chars)"
    assert mask(STRIPE_LIKE := fake("sk_live_", 24)).startswith("sk_live_...")
    assert STRIPE_LIKE[-4:] in mask(STRIPE_LIKE)
    # a random first chunk is not treated as a provider prefix
    assert mask("Ab3dE_" + fake("", 30)).startswith("...")


def test_rule_lookup_table() -> None:
    assert RULES_BY_ID["secrets.github.token"].provider == "GitHub"
    ctx = MatchContext(fake("AIza", 35), "maps.googleapis.com", frozenset(), "x")
    assert v.google_api_key(ctx).title == "Google Maps API key"
