"""Provider secret rules, as data.

Each rule says: what the secret looks like (regex; group 1 = the value), which cheap keywords must appear in the
file before the regex is worth running, how bad it is, and how to fix it. Positive/negative examples are
generated (see `model.fake`) so no real-looking token is ever written into this repository.

Prefixes were cross-checked against providers' published formats and public rule sets (gitleaks, GitHub's
secret-scanning partner list). Regexes use bounded repetition only (no catastrophic backtracking on hostile input).
"""

from __future__ import annotations

import re
import zlib

from scanner.engine.secrets import validators as v
from scanner.engine.secrets.model import ALNUM, B64URL, HEX, SecretRule, fake

ROTATE = "Revoke this key in the provider's dashboard, create a new one, and load it from an environment variable " \
         "or secret manager on the server. Deleting it from the code is not enough: it is already in git history."
# The left boundary ("not inside a longer token") is checked by the scanner in code, NOT here: a pattern that
# starts with a literal (ghp_, sk_live_ ...) lets Python's regex engine jump straight to candidates, while a
# leading look-behind makes it try every position.
B = ""
E = r"(?![A-Za-z0-9_\-])"    # right boundary


def _r(pattern: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(pattern, flags)


def _ex(*values: str) -> tuple[str, ...]:
    return values


def _is_netrc(path: str) -> bool:
    return path.rsplit("/", 1)[-1].lower() in {".netrc", "_netrc"}


def _is_pypirc(path: str) -> bool:
    return path.rsplit("/", 1)[-1].lower() == ".pypirc"


_GH_BODY = fake("", 30)
_JWT_HDR = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"  # {"alg":"HS256","typ":"JWT"}
# {"iss":"supabase","ref":"abcdefghijklmnop","role":"service_role","iat":1700000000,"exp":2000000000}
_JWT_SERVICE = _JWT_HDR + ".eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImFiY2RlZmdoaWprbG1ub3AiLCJyb2xlIjoic2VydmljZV9yb2xlIiwi" \
    "aWF0IjoxNzAwMDAwMDAwLCJleHAiOjIwMDAwMDAwMDB9." + fake("", 43, B64URL)

RULES: tuple[SecretRule, ...] = (
    # ------------------------------------------------------------ cloud
    SecretRule(
        id="secrets.aws.access_key_id", show_prefix=4, provider="AWS", title="AWS access key ID",
        pattern=_r(B + r"((?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})" + E), keywords=("akia", "asia", "abia", "acca"),
        severity="medium", validate=v.not_placeholder,
        explanation="An AWS key ID. On its own it can't sign requests, but it is half of a credential pair; "
                    "search for the secret access key next to it.",
        fix=ROTATE, positives=_ex("aws_key = '" + fake("AKIA", 16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") + "'"),
        negatives=_ex("key = 'AKIAIOSFODNN7EXAMPLE'", "AKIA_SOMETHING_ELSE"),
    ),
    SecretRule(
        id="secrets.aws.secret_access_key", provider="AWS", title="AWS secret access key",
        pattern=_r(r"(?i)aws.{0,24}?(?:secret|sk|private).{0,24}?[\"'`:=\s]{1,6}([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])"),
        keywords=("aws",), severity="critical", validate=v.aws_secret,
        explanation="A full AWS credential: it can act as that IAM user on your cloud account.",
        fix=ROTATE, positives=_ex("AWS_SECRET_ACCESS_KEY=" + fake("", 40, ALNUM + "/+")),
        negatives=_ex("aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                      "aws_secret = " + "a" * 40),
    ),
    SecretRule(
        id="secrets.gcp.service_account", provider="Google Cloud", title="Google Cloud service-account private key",
        pattern=_r(r"\"private_key\"\s*:\s*\"(-----BEGIN (?:RSA )?PRIVATE KEY-----"
                   r"(?:\\n|\\r|[A-Za-z0-9+/=\s]){64,8000}?"
                   r"-----END (?:RSA )?PRIVATE KEY-----(?:\\n)?)\""),
        keywords=("service_account",), severity="critical", validate=v.pem_key,
        explanation="A service-account key file: full API access to the Google Cloud project as that account.",
        fix=ROTATE,
        positives=_ex('{"type": "service_account", "private_key": "-----BEGIN PRIVATE KEY-----\\n'
                      + fake("MIIE", 120, ALNUM + "+/") + '\\n-----END PRIVATE KEY-----\\n"}'),
        negatives=_ex('{"type": "service_account", "private_key": "-----BEGIN PRIVATE KEY-----\\n...\\n'
                      '-----END PRIVATE KEY-----\\n"}'),
    ),
    SecretRule(
        id="secrets.google.api_key", show_prefix=4, provider="Google", title="Google API key",
        pattern=_r(B + r"(AIza[0-9A-Za-z_\-]{35})" + E), keywords=("aiza",), severity="medium",
        validate=v.google_api_key,
        explanation="A Google API key. What it can do depends on which APIs it is enabled for.",
        fix="Restrict the key (HTTP referrers / API list) in Google Cloud, or rotate it if it is a server key.",
        positives=_ex("key = '" + fake("AIza", 35, B64URL) + "'",
                      "firebaseConfig = { apiKey: '" + fake("AIza", 35, B64URL)
                      + "', authDomain: 'x.firebaseapp.com' }",
                      "genai.configure(api_key='" + fake("AIza", 35, B64URL) + "')  # gemini"),
        negatives=_ex("AIzaSy-your-api-key-here-xxxxxxxxxxxxxxx",),
    ),
    SecretRule(
        id="secrets.google.oauth_client_secret", provider="Google", title="Google OAuth client secret",
        pattern=_r(B + r"(GOCSPX-[A-Za-z0-9_\-]{28})" + E), keywords=("gocspx-",), severity="high",
        validate=v.not_placeholder, explanation="Lets anyone impersonate your app in Google sign-in flows.",
        fix=ROTATE, positives=_ex("client_secret: " + fake("GOCSPX-", 28, B64URL)),
    ),
    SecretRule(
        id="secrets.firebase.fcm_server_key", show_prefix=4, provider="Firebase",
        title="Firebase Cloud Messaging server key",
        pattern=_r(B + r"(AAAA[A-Za-z0-9_\-]{7}:APA91b[A-Za-z0-9_\-]{134})" + E), keywords=("apa91b",),
        severity="high", validate=v.not_placeholder,
        explanation="Lets anyone send push notifications to all your users.", fix=ROTATE,
        positives=_ex("FCM = '" + fake("AAAA", 7, B64URL) + ":" + fake("APA91b", 134, B64URL) + "'"),
    ),
    SecretRule(
        id="secrets.azure.storage_key", provider="Azure", title="Azure storage account key",
        pattern=_r(r"(?i)AccountKey=([A-Za-z0-9+/]{86}==)"), keywords=("accountkey",), severity="critical",
        validate=v.not_placeholder, explanation="Full read/write access to the storage account.", fix=ROTATE,
        positives=_ex("DefaultEndpointsProtocol=https;AccountName=x;AccountKey=" + fake("", 86, ALNUM + "+/") + "=="),
    ),
    SecretRule(
        id="secrets.digitalocean.token", provider="DigitalOcean", title="DigitalOcean token",
        pattern=_r(B + r"(do[por]_v1_[a-f0-9]{64})" + E), keywords=("_v1_",), severity="high",
        validate=v.not_placeholder, explanation="Access to the DigitalOcean account (droplets, databases).",
        fix=ROTATE, positives=_ex("token = '" + fake("dop_v1_", 64, HEX) + "'"),
    ),
    # ------------------------------------------------------------ code hosting and package registries
    SecretRule(
        id="secrets.github.token", provider="GitHub", title="GitHub token",
        pattern=_r(B + r"(gh[pousr]_[A-Za-z0-9]{36})" + E), keywords=("ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
        severity="high", validate=v.github_token,
        explanation="Acts as the GitHub user or app that owns it (read/write repos, depending on scopes).",
        fix=ROTATE,
        positives=_ex("token = 'ghp_" + _GH_BODY + v.base62(zlib.crc32(_GH_BODY.encode()), 6) + "'",
                      "GH=" + fake("gho_", 36)),
        negatives=_ex("ghp_" + "x" * 36, "ghp_" + fake("", 20)),
    ),
    SecretRule(
        id="secrets.github.fine_grained_pat", provider="GitHub", title="GitHub fine-grained personal access token",
        pattern=_r(B + r"(github_pat_[A-Za-z0-9]{20,30}_[A-Za-z0-9]{50,70})" + E), keywords=("github_pat_",),
        severity="high", validate=v.not_placeholder,
        explanation="Acts as the GitHub user on the repositories the token was granted.", fix=ROTATE,
        positives=_ex("GITHUB_TOKEN=" + fake("github_pat_", 22) + "_" + fake("", 59)),
    ),
    SecretRule(
        id="secrets.gitlab.token", provider="GitLab", title="GitLab token",
        pattern=_r(B + r"(gl(?:pat|ptt|dt|rt|cbt|oas|ft|imt|agent|soat)-[A-Za-z0-9_\-.]{20,90})" + E),
        keywords=("glpat-", "glptt-", "gldt-", "glrt-", "glcbt-", "gloas-", "glft-", "glimt-", "glagent-", "glsoat-"),
        severity="high", validate=v.not_placeholder,
        explanation="Access to GitLab projects as the token's owner.", fix=ROTATE,
        positives=_ex("token: " + fake("glpat-", 20, B64URL)),
    ),
    SecretRule(
        id="secrets.npm.token", provider="npm", title="npm access token",
        pattern=_r(B + r"(npm_[A-Za-z0-9]{36})" + E), keywords=("npm_",), severity="high", validate=v.not_placeholder,
        explanation="Can publish packages as you: a supply-chain attack on everyone who installs them.", fix=ROTATE,
        positives=_ex("//registry.npmjs.org/:_authToken=" + fake("npm_", 36)),
    ),
    SecretRule(
        id="secrets.npm.authtoken", provider="npm registry", title="Registry auth token in .npmrc",
        pattern=_r(r"(?i)_auth(?:Token)?\s*=\s*[\"']?([^\s\"'$]{16,512})"), keywords=("_auth",), severity="high",
        only_files=lambda p: p.rsplit("/", 1)[-1].lower() in {".npmrc", ".yarnrc", ".yarnrc.yml"},
        validate=v.not_placeholder,
        explanation="A package-registry credential (npm, GitHub Packages, Artifactory ...).",
        fix=ROTATE + " Use `_authToken=${NPM_TOKEN}` in .npmrc.",
        positives=_ex("//npm.pkg.github.com/:_authToken=" + fake("", 40)),
        negatives=_ex("//registry.npmjs.org/:_authToken=${NPM_TOKEN}",),
    ),
    SecretRule(
        id="secrets.pypi.token", provider="PyPI", title="PyPI upload token",
        pattern=_r(B + r"(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,250})" + E), keywords=("pypi-ageicHlwaS5vcmc".lower(),),
        severity="high", validate=v.not_placeholder,
        explanation="Can publish new versions of your Python packages.", fix=ROTATE,
        positives=_ex("password = " + fake("pypi-AgEIcHlwaS5vcmc", 70, B64URL)),
    ),
    SecretRule(
        id="secrets.pypirc.password", provider="PyPI", title="Password in .pypirc",
        pattern=_r(r"(?im)^\s*password\s*[:=]\s*(\S{6,200})\s*$"), keywords=("password",), severity="high",
        only_files=_is_pypirc, validate=v.not_placeholder,
        explanation="A package-index password.", fix=ROTATE,
        positives=_ex("password = " + fake("", 14)),
    ),
    SecretRule(
        id="secrets.netrc.password", provider="netrc", title="Password in .netrc",
        pattern=_r(r"(?i)\bpassword\s+(\S{4,200})"), keywords=("password",), severity="high",
        only_files=_is_netrc, validate=v.not_placeholder,
        explanation="A machine login used by git/curl.", fix=ROTATE,
        positives=_ex("machine github.com login me password " + fake("", 20)),
    ),
    SecretRule(
        id="secrets.docker.registry_auth", provider="Docker", title="Docker registry credentials",
        pattern=_r(r"\"auth\"\s*:\s*\"([A-Za-z0-9+/]{16,400}={0,2})\""), keywords=("\"auth\"",), severity="high",
        only_files=lambda p: p.lower().endswith((".dockercfg", "docker/config.json", ".docker/config.json")),
        validate=v.not_placeholder,
        explanation="Base64 `user:password` for a container registry.", fix=ROTATE,
        positives=_ex('{"auths": {"r.io": {"auth": "' + fake("", 32, ALNUM + "+/") + '"}}}'),
    ),
    # ------------------------------------------------------------ payments
    SecretRule(
        id="secrets.stripe.secret_key", provider="Stripe", title="Stripe secret key",
        pattern=_r(B + r"((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,247})" + E),
        keywords=("sk_live_", "rk_live_", "sk_test_", "rk_test_"), severity="critical", validate=v.stripe_or_clerk,
        explanation="Server-side payment key: can create charges, refunds and read customer data.", fix=ROTATE,
        positives=_ex("stripe.api_key = '" + fake("sk_live_", 24) + "'", "STRIPE_KEY=" + fake("rk_live_", 30)),
        negatives=_ex("sk_live_" + "x" * 24, "sk_live_your_key_here_please"),
    ),
    SecretRule(
        id="secrets.stripe.webhook_secret", provider="Stripe", title="Stripe webhook signing secret",
        pattern=_r(B + r"(whsec_[A-Za-z0-9+/]{32,64})" + E), keywords=("whsec_",), severity="high",
        validate=v.not_placeholder,
        explanation="Lets an attacker forge Stripe webhook events (e.g. fake 'payment succeeded').", fix=ROTATE,
        positives=_ex("WEBHOOK=" + fake("whsec_", 32)),
    ),
    SecretRule(
        id="secrets.stripe.publishable_key", provider="Stripe", title="Stripe/Clerk publishable key",
        pattern=_r(B + r"(pk_(?:live|test)_[A-Za-z0-9]{20,247})" + E), keywords=("pk_live_", "pk_test_"),
        severity="info", public_by_design=True, validate=v.stripe_public,
        explanation="Public by design: meant for the browser.", fix="Nothing to do.",
        positives=_ex("pk = '" + fake("pk_live_", 24) + "'"),
    ),
    SecretRule(
        id="secrets.razorpay.key_id", provider="Razorpay", title="Razorpay key id",
        pattern=_r(B + r"(rzp_(?:live|test)_[A-Za-z0-9]{14})" + E), keywords=("rzp_live_", "rzp_test_"),
        severity="info", public_by_design=True, validate=v.razorpay_key_id,
        explanation="Public by design (used in checkout pages).", fix="Keep the key SECRET on the server only.",
        positives=_ex("key: '" + fake("rzp_live_", 14) + "'"),
    ),
    SecretRule(
        id="secrets.razorpay.key_secret", provider="Razorpay", title="Razorpay key secret",
        pattern=_r(r"(?i)razorpay.{0,30}?secret.{0,12}?[\"'`:=\s]{1,6}([A-Za-z0-9]{24})(?![A-Za-z0-9])"),
        keywords=("razorpay",), severity="critical", validate=v.not_placeholder,
        explanation="Server-side payment secret: can create orders, refunds and read payments.", fix=ROTATE,
        positives=_ex("RAZORPAY_KEY_SECRET=" + fake("", 24)),
    ),
    SecretRule(
        id="secrets.square.token", provider="Square", title="Square access token / OAuth secret",
        pattern=_r(B + r"(sq0(?:atp|csp)-[A-Za-z0-9_\-]{22,43}|EAAA[A-Za-z0-9_\-]{60})" + E),
        keywords=("sq0atp-", "sq0csp-", "eaaa"), severity="critical", validate=v.not_placeholder,
        explanation="Payment API access.", fix=ROTATE, positives=_ex("t=" + fake("sq0csp-", 43, B64URL)),
    ),
    SecretRule(
        id="secrets.braintree.token", provider="PayPal/Braintree", title="PayPal Braintree access token",
        pattern=_r(r"(access_token\$production\$[a-z0-9]{16}\$[a-f0-9]{32})"), keywords=("access_token$production",),
        severity="critical", validate=v.not_placeholder, explanation="Production payment access.", fix=ROTATE,
        positives=_ex("t=access_token$production$" + fake("", 16, "abcdefghijklmnopqrstuvwxyz0123456789") + "$"
                      + fake("", 32, HEX)),
    ),
    SecretRule(
        id="secrets.shopify.token", provider="Shopify", title="Shopify access token / secret",
        pattern=_r(B + r"(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})" + E),
        keywords=("shpat_", "shpca_", "shppa_", "shpss_"), severity="high", validate=v.not_placeholder,
        explanation="Admin API access to the shop (orders, customers).", fix=ROTATE,
        positives=_ex("SHOPIFY=" + fake("shpat_", 32, HEX)),
    ),
    # ------------------------------------------------------------ AI providers (denial of wallet)
    SecretRule(
        id="secrets.openai.api_key", provider="OpenAI", title="OpenAI API key",
        pattern=_r(B + r"(sk-(?:proj|svcacct|admin|None)-[A-Za-z0-9_\-]{40,200}"
                   r"|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})"
                   + E),
        keywords=("sk-proj-", "sk-svcacct-", "sk-admin-", "sk-none-", "t3blbkfj"), severity="high",
        validate=v.openai_key,
        explanation="An AI key: anyone who has it can run up your bill (\"denial of wallet\") and read your files "
                    "and assistants.",
        fix=ROTATE, positives=_ex("OPENAI_API_KEY=" + fake("sk-proj-", 80, B64URL),
                                  "key='" + fake("sk-", 20) + "T3BlbkFJ" + fake("", 20) + "'"),
        negatives=_ex("sk-proj-your-key-here",),
    ),
    SecretRule(
        id="secrets.anthropic.api_key", provider="Anthropic", title="Anthropic API key",
        pattern=_r(B + r"(sk-ant-(?:api|admin)\d\d-[A-Za-z0-9_\-]{80,120})" + E), keywords=("sk-ant-",),
        severity="high", validate=v.anthropic_key,
        explanation="An AI key: anyone who has it can run up your bill (\"denial of wallet\").", fix=ROTATE,
        positives=_ex("ANTHROPIC_API_KEY=" + fake("sk-ant-api03-", 93, B64URL) + "AA"),
    ),
    SecretRule(
        id="secrets.openrouter.api_key", provider="OpenRouter", title="OpenRouter API key",
        pattern=_r(B + r"(sk-or-v1-[a-f0-9]{64})" + E), keywords=("sk-or-v1-",), severity="high",
        validate=v.not_placeholder, explanation="An AI key (denial of wallet).", fix=ROTATE,
        positives=_ex("k=" + fake("sk-or-v1-", 64, HEX)),
    ),
    SecretRule(
        id="secrets.groq.api_key", provider="Groq", title="Groq API key",
        pattern=_r(B + r"(gsk_[A-Za-z0-9]{52})" + E), keywords=("gsk_",), severity="high", validate=v.not_placeholder,
        explanation="An AI key (denial of wallet).", fix=ROTATE, positives=_ex("GROQ_API_KEY=" + fake("gsk_", 52)),
    ),
    SecretRule(
        id="secrets.xai.api_key", provider="xAI", title="xAI (Grok) API key",
        pattern=_r(B + r"(xai-[A-Za-z0-9]{80})" + E), keywords=("xai-",), severity="high", validate=v.not_placeholder,
        explanation="An AI key (denial of wallet).", fix=ROTATE, positives=_ex("XAI_API_KEY=" + fake("xai-", 80)),
    ),
    SecretRule(
        id="secrets.perplexity.api_key", provider="Perplexity", title="Perplexity API key",
        pattern=_r(B + r"(pplx-[A-Za-z0-9]{48})" + E), keywords=("pplx-",), severity="high", validate=v.not_placeholder,
        explanation="An AI key (denial of wallet).", fix=ROTATE, positives=_ex("k=" + fake("pplx-", 48)),
    ),
    SecretRule(
        id="secrets.huggingface.token", provider="Hugging Face", title="Hugging Face access token",
        pattern=_r(B + r"(hf_[A-Za-z]{34})" + E), keywords=("hf_",), severity="high", validate=v.not_placeholder,
        explanation="Access to private models/datasets and paid inference.", fix=ROTATE,
        positives=_ex("HF_TOKEN=" + fake("hf_", 34, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")),
    ),
    SecretRule(
        id="secrets.replicate.token", provider="Replicate", title="Replicate API token",
        pattern=_r(B + r"(r8_[A-Za-z0-9]{37})" + E), keywords=("r8_",), severity="high", validate=v.not_placeholder,
        explanation="An AI key (denial of wallet).", fix=ROTATE, positives=_ex("REPLICATE=" + fake("r8_", 37)),
    ),
    # ------------------------------------------------------------ databases and backends
    SecretRule(
        id="secrets.supabase.jwt", provider="Supabase / JWT", title="JSON Web Token",
        pattern=_r(B + r"(eyJ[A-Za-z0-9_\-]{10,500}\.eyJ[A-Za-z0-9_\-]{10,4000}\.[A-Za-z0-9_\-]{10,600})" + E),
        keywords=("eyj",), severity="medium", confidence="medium", validate=v.jwt,
        explanation="A signed token. Depending on its claims it may grant access to an API or database.",
        fix="If this is a server key (e.g. Supabase service_role), rotate it (Supabase: reset the JWT secret) and keep "
            "it server-side only.",
        positives=_ex("SUPABASE_SERVICE_ROLE_KEY=" + _JWT_SERVICE,),
        negatives=_ex("eyJhbGciOiJIUzI1NiJ9.eyJub3RhIjoidG9rZW4.not-valid-base64!!",),
    ),
    SecretRule(
        id="secrets.supabase.secret_key", provider="Supabase", title="Supabase secret key",
        pattern=_r(B + r"(sb_secret_[A-Za-z0-9_\-]{20,80})" + E), keywords=("sb_secret_",), severity="critical",
        validate=v.not_placeholder,
        explanation="Bypasses every Row Level Security rule: full read/write on the database.", fix=ROTATE,
        positives=_ex("SUPABASE_SECRET_KEY=" + fake("sb_secret_", 32, B64URL)),
    ),
    SecretRule(
        id="secrets.supabase.publishable_key", provider="Supabase", title="Supabase publishable key",
        pattern=_r(B + r"(sb_publishable_[A-Za-z0-9_\-]{20,80})" + E), keywords=("sb_publishable_",), severity="info",
        public_by_design=True, validate=v.not_placeholder,
        explanation="Public by design; safe only if Row Level Security is on for every table.", fix="Nothing to do.",
        positives=_ex("k=" + fake("sb_publishable_", 32, B64URL)),
    ),
    SecretRule(
        id="secrets.url.credentials", provider="Database / service URL", title="Connection URL with a password",
        pattern=_r(r"((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver"
                   r"|cloudinary|ftp|sftp|https?)://[^\s:@/'\"`<>]{0,128}:[^\s@/'\"`<>]{1,256}@[^\s/'\"`<>?#]{1,253})"),
        keywords=("://",), severity="high", validate=v.url_password,
        explanation="A connection string with an embedded password: direct access to the database or service.",
        fix="Rotate the password and read the URL from an environment variable on the server.",
        positives=_ex("DATABASE_URL=postgres://app:" + fake("", 18) + "@db.prod-cluster.aws.com:5432/app",
                      "mongodb+srv://admin:" + fake("", 16) + "@cluster0.mongodb.net/shop"),
        negatives=_ex("postgres://user:password@localhost:5432/db", "postgres://u:${DB_PASS}@db.example.com/x",
                      "https://user:<password>@host.com"),
    ),
    SecretRule(
        id="secrets.private_key", provider="Private key", title="Private key",
        pattern=_r(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"
                   r"(?:\\n|\\r|[A-Za-z0-9+/=:,\- \t\r\n]){64,16000}?"
                   r"-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?"
                   r"PRIVATE KEY(?: BLOCK)?-----)"),
        keywords=("private key",), severity="high", validate=v.pem_key,
        explanation="A private key (TLS, SSH, signing or encryption): whoever has it can impersonate the server or "
                    "user, or decrypt traffic.",
        fix="Generate a new key pair, revoke/replace the old certificate or authorized key, and keep keys out of the "
            "repository (secret manager or deploy-time mount).",
        positives=_ex("-----BEGIN RSA PRIVATE KEY-----\n" + fake("MIIEow", 64, ALNUM + "+/") + "\n"
                      + fake("", 64, ALNUM + "+/") + "\n-----END RSA PRIVATE KEY-----",),
        negatives=_ex("-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----",),
    ),
    # ------------------------------------------------------------ messaging, email, chat
    SecretRule(
        id="secrets.slack.token", provider="Slack", title="Slack token",
        pattern=_r(B + r"(xox[abposr]-(?:\d{6,15}-){1,3}[A-Za-z0-9\-]{10,64}"
                   r"|xapp-\d-[A-Z0-9]{8,14}-\d{10,15}-[a-f0-9]{40,80})"
                   + E),
        keywords=("xoxb-", "xoxp-", "xoxa-", "xoxo-", "xoxs-", "xoxr-", "xapp-"), severity="high",
        validate=v.not_placeholder, explanation="Reads and posts messages in your Slack workspace.", fix=ROTATE,
        positives=_ex("SLACK=" + "xoxb-" + fake("", 12, "0123456789") + "-" + fake("", 13, "0123456789") + "-"
                      + fake("", 24)),
    ),
    SecretRule(
        id="secrets.slack.webhook", provider="Slack", title="Slack incoming webhook URL",
        pattern=_r(r"(https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/_\-]{20,120})"),
        keywords=("hooks.slack.com",), severity="medium", validate=v.not_placeholder,
        explanation="Anyone can post messages (including phishing links) into your channel.", fix=ROTATE,
        positives=_ex("url = 'https://hooks.slack.com/services/" + fake("T", 10, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
                      + "/" + fake("B", 10, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") + "/" + fake("", 24) + "'"),
    ),
    SecretRule(
        id="secrets.discord.webhook", provider="Discord", title="Discord webhook URL",
        pattern=_r(r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[A-Za-z0-9_\-]{60,80})"),
        keywords=("discord",), severity="medium", validate=v.not_placeholder,
        explanation="Anyone can post into the Discord channel.", fix=ROTATE,
        positives=_ex("https://discord.com/api/webhooks/" + fake("", 18, "0123456789") + "/" + fake("", 68, B64URL)),
    ),
    SecretRule(
        id="secrets.discord.bot_token", provider="Discord", title="Discord bot token",
        pattern=_r(B + r"([MNO][A-Za-z0-9_\-]{23,25}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,38})" + E),
        keywords=("discord",), severity="high", validate=v.not_placeholder,
        explanation="Full control of the Discord bot.", fix=ROTATE,
        positives=_ex("DISCORD_TOKEN=" + fake("M", 23, B64URL) + "." + fake("", 6, B64URL) + "."
                      + fake("", 27, B64URL)),
    ),
    SecretRule(
        id="secrets.telegram.bot_token", provider="Telegram", title="Telegram bot token",
        pattern=_r(B + r"(\d{8,10}:AA[A-Za-z0-9_\-]{33})" + E), keywords=(":aa",), severity="high",
        validate=v.not_placeholder, explanation="Full control of the Telegram bot.", fix=ROTATE,
        positives=_ex("BOT=" + fake("", 10, "0123456789") + ":AA" + fake("", 33, B64URL)),
    ),
    SecretRule(
        id="secrets.twilio.api_key", show_prefix=2, provider="Twilio", title="Twilio API key",
        pattern=_r(B + r"(SK[0-9a-fA-F]{32})" + E), keywords=("twilio",), severity="high", validate=v.not_placeholder,
        explanation="Send SMS / make calls on your Twilio account (billed to you).", fix=ROTATE,
        positives=_ex("twilio_key = '" + fake("SK", 32, HEX) + "'"),
    ),
    SecretRule(
        id="secrets.sendgrid.api_key", provider="SendGrid", title="SendGrid API key",
        pattern=_r(B + r"(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})" + E), keywords=("sg.",), severity="high",
        validate=v.not_placeholder, explanation="Send email as your domain (phishing).", fix=ROTATE,
        positives=_ex("SENDGRID=" + fake("SG.", 22, B64URL) + "." + fake("", 43, B64URL)),
    ),
    SecretRule(
        id="secrets.mailgun.api_key", provider="Mailgun", title="Mailgun API key",
        pattern=_r(B + r"(key-[0-9a-f]{32})" + E), keywords=("mailgun",), severity="high", validate=v.not_placeholder,
        explanation="Send email as your domain (phishing).", fix=ROTATE,
        positives=_ex("mailgun_api_key = '" + fake("key-", 32, HEX) + "'"),
    ),
    SecretRule(
        id="secrets.resend.api_key", provider="Resend", title="Resend API key",
        pattern=_r(B + r"(re_[A-Za-z0-9]{8}_[A-Za-z0-9]{24})" + E), keywords=("re_",), severity="high",
        validate=v.not_placeholder, explanation="Send email as your domain (phishing).", fix=ROTATE,
        positives=_ex("RESEND_API_KEY=" + fake("re_", 8) + "_" + fake("", 24)),
    ),
    SecretRule(
        id="secrets.mapbox.secret_token", provider="Mapbox", title="Mapbox secret token",
        pattern=_r(B + r"(sk\.eyJ[A-Za-z0-9_\-]{20,200}\.[A-Za-z0-9_\-]{20,60})" + E), keywords=("sk.eyj",),
        severity="high", validate=v.not_placeholder, explanation="Account-level Mapbox access (billed).", fix=ROTATE,
        positives=_ex("MAPBOX=sk.eyJ" + fake("", 60, B64URL) + "." + fake("", 22, B64URL)),
    ),
    # ------------------------------------------------------------ developer tools
    SecretRule(
        id="secrets.postman.api_key", provider="Postman", title="Postman API key",
        pattern=_r(B + r"(PMAK-[a-f0-9]{24}-[a-f0-9]{34})" + E), keywords=("pmak-",), severity="high",
        validate=v.not_placeholder, explanation="Access to your Postman workspaces (often full of other keys).",
        fix=ROTATE, positives=_ex("k=" + fake("PMAK-", 24, HEX) + "-" + fake("", 34, HEX)),
    ),
    SecretRule(
        id="secrets.linear.api_key", provider="Linear", title="Linear API key",
        pattern=_r(B + r"(lin_api_[A-Za-z0-9]{40})" + E), keywords=("lin_api_",), severity="high",
        validate=v.not_placeholder, explanation="Access to your Linear issues.", fix=ROTATE,
        positives=_ex("LINEAR=" + fake("lin_api_", 40)),
    ),
    SecretRule(
        id="secrets.notion.token", provider="Notion", title="Notion integration token",
        pattern=_r(B + r"(ntn_[0-9]{11}[A-Za-z0-9]{35})" + E), keywords=("ntn_",), severity="high",
        validate=v.not_placeholder, explanation="Access to the Notion pages shared with the integration.",
        fix=ROTATE, positives=_ex("NOTION=ntn_" + fake("", 11, "0123456789") + fake("", 35)),
    ),
    SecretRule(
        id="secrets.atlassian.api_token", show_prefix=6, provider="Atlassian", title="Atlassian API token",
        pattern=_r(B + r"(ATATT3xFfGF0[A-Za-z0-9_\-=]{150,250})" + E), keywords=("atatt3xffgf0",), severity="high",
        validate=v.not_placeholder, explanation="Jira/Confluence access as the token's owner.", fix=ROTATE,
        positives=_ex("JIRA=" + fake("ATATT3xFfGF0", 180, B64URL)),
    ),
    SecretRule(
        id="secrets.doppler.token", provider="Doppler", title="Doppler token",
        pattern=_r(B + r"(dp\.(?:pt|st|sa|ct|scim)\.[A-Za-z0-9]{40,44})" + E),
        keywords=("dp.pt.", "dp.st.", "dp.sa.", "dp.ct."), severity="critical", validate=v.not_placeholder,
        explanation="A secret-manager token: it unlocks every other secret in the project.", fix=ROTATE,
        positives=_ex("DOPPLER_TOKEN=" + fake("dp.st.", 43)),
    ),
)

RULES_BY_ID = {r.id: r for r in RULES}
