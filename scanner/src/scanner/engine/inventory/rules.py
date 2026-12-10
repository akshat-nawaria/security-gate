"""Keep-or-skip rules, applied to each archive entry BEFORE anything is written to disk.

Two passes, so we never read bytes we don't need:
- `decide_by_path(path, size)` — from the name and declared size alone (most skips happen here,
  including whole `node_modules/` trees, without decompressing a byte into memory);
- `looks_binary(head)` — once the first 8 KB are in hand, refuse files containing a NUL byte.

Security-relevant files (`.env*`, lockfiles, CI, database rules, source maps) are "always keep":
they win over the extension rules, but NOT over the dependency/build folder rules
(a `.env` inside `node_modules/somepkg/` belongs to someone else's package).
"""

from __future__ import annotations

from dataclasses import dataclass

from scanner.shared.models import Limits

SKIP_DIRS = frozenset(
    {
        # dependency folders
        "node_modules",
        ".venv",
        "venv",
        "site-packages",
        "bower_components",
        "jspm_packages",
        # build output and caches
        "dist",
        "build",
        ".next",
        ".nuxt",
        ".svelte-kit",
        "out",
        "coverage",
        "__pycache__",
        ".turbo",
        ".cache",
        ".parcel-cache",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        # version-control internals (never inside a tarball, but can be inside a zip or a local folder)
        ".git",
        ".hg",
        ".svn",
    }
)
SKIP_DIR_PAIRS = frozenset({("vendor", "bundle")})  # Ruby's bundler output

MEDIA_EXT = frozenset(
    [
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".bmp",
        ".ico",
        ".webp",
        ".avif",
        ".tif",
        ".tiff",
        ".heic",
        ".psd",
        ".ai",
        ".sketch",
        ".fig",
        ".mp3",
        ".wav",
        ".ogg",
        ".flac",
        ".m4a",
        ".aac",
        ".mp4",
        ".mov",
        ".avi",
        ".mkv",
        ".webm",
        ".m4v",
        ".ttf",
        ".otf",
        ".woff",
        ".woff2",
        ".eot",
        ".pdf",
    ]
)
ARCHIVE_BINARY_EXT = frozenset(
    [
        ".zip",
        ".tar",
        ".gz",
        ".tgz",
        ".bz2",
        ".xz",
        ".7z",
        ".rar",
        ".zst",
        ".jar",
        ".war",
        ".ear",
        ".apk",
        ".ipa",
        ".aab",
        ".dmg",
        ".iso",
        ".deb",
        ".rpm",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".a",
        ".lib",
        ".o",
        ".obj",
        ".bin",
        ".class",
        ".wasm",
        ".pyc",
        ".pyo",
        ".pyd",
        ".whl",
        ".egg",
        ".sqlite",
        ".sqlite3",
        ".db",
        ".mdb",
        ".parquet",
        ".pkl",
        ".pickle",
        ".npy",
        ".npz",
        ".h5",
        ".onnx",
        ".pt",
        ".ckpt",
        ".safetensors",
    ]
)

LOCKFILES = frozenset(
    {
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lock",
        "bun.lockb",
        "poetry.lock",
        "uv.lock",
        "pipfile.lock",
        "pdm.lock",
        "composer.lock",
        "gemfile.lock",
        "cargo.lock",
        "go.sum",
    }
)


# Private keys and key stores. Kept always — even the binary ones (.p12/.jks contain NUL bytes).
# Private keys / key stores: labelled secret_file.
KEY_FILE_EXT = frozenset({".key", ".p12", ".pfx", ".jks", ".keystore", ".ppk", ".p8"})
# Certificates, signatures, public keys: usually public, but always kept — a .pem can hold a private
# key, and the secrets feature (which reads content) decides that, not the file name.
CERT_EXT = frozenset({".pem", ".crt", ".cer", ".der", ".asc", ".gpg", ".sig", ".pub", ".csr"})
KEY_FILE_NAMES = frozenset(
    {
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "credentials",
        ".htpasswd",
        "service-account.json",
        "serviceaccountkey.json",
        "google-services.json",
        "googleservice-info.plist",
    }
)
BINARY_KEY_EXT = frozenset({".p12", ".pfx", ".jks", ".keystore", ".der", ".gpg"})


def is_key_file(base_lower: str) -> bool:
    return ext_of(base_lower) in KEY_FILE_EXT or base_lower in KEY_FILE_NAMES


def binary_allowed(path: str) -> bool:
    return ext_of(path) in BINARY_KEY_EXT


@dataclass(frozen=True)
class Decision:
    keep: bool
    reason: str | None = None  # why it was skipped (None when kept)
    max_bytes: int = 0  # size cap that applies to this file if kept


def ext_of(name: str) -> str:
    base = name.rsplit("/", 1)[-1].lower()
    dot = base.rfind(".")
    return base[dot:] if dot > 0 else ""


def is_env_file(base_lower: str) -> bool:
    return base_lower == ".env" or base_lower.startswith(".env.") or base_lower.endswith(".env")


def is_lockfile(base_lower: str) -> bool:
    if base_lower in LOCKFILES:
        return True
    # requirements.txt, requirements-dev.txt, requirements/prod.txt are pinned dependency lists
    return base_lower.startswith("requirements") and base_lower.endswith(".txt")


def is_always_keep(path: str) -> bool:
    lower = path.lower()
    base = lower.rsplit("/", 1)[-1]
    if is_env_file(base) or is_lockfile(base) or base.endswith(".map") or is_key_file(base) or ext_of(base) in CERT_EXT:
        return True
    if lower.startswith((".github/", ".gitlab-ci", ".circleci/")) or "/.github/" in lower:
        return True
    if base in {
        ".npmrc",
        ".yarnrc",
        ".yarnrc.yml",
        ".pypirc",
        ".netrc",
        ".dockercfg",
        "firebase.json",
        ".firebaserc",
        "firestore.rules",
        "storage.rules",
        "database.rules.json",
    }:
        return True
    return lower.startswith("supabase/") or "/supabase/" in lower


def skipped_dir(path: str) -> str | None:
    """Name of the dependency/build folder this path sits in, if any."""
    parts = path.split("/")[:-1]
    for i, seg in enumerate(parts):
        low = seg.lower()
        if low in SKIP_DIRS:
            return low
        if i + 1 < len(parts) and (low, parts[i + 1].lower()) in SKIP_DIR_PAIRS:
            return "vendor/bundle"
    return None


def size_cap(path: str, limits: Limits) -> int:
    base = path.rsplit("/", 1)[-1].lower()
    if is_lockfile(base):
        return limits.max_lockfile_bytes
    if base.endswith(".map"):
        return limits.max_sourcemap_bytes
    return limits.max_file_bytes


def decide_by_path(path: str, size: int, limits: Limits) -> Decision:
    folder = skipped_dir(path)
    if folder is not None:
        return Decision(False, folder)
    cap = size_cap(path, limits)
    if not is_always_keep(path):
        ext = ext_of(path)
        if ext in MEDIA_EXT:
            return Decision(False, "media")
        if ext in ARCHIVE_BINARY_EXT:
            return Decision(False, "archive_or_binary")
    if size > cap:
        return Decision(False, "too_large")
    return Decision(True, None, cap)


def looks_binary(head: bytes) -> bool:
    """Git's own heuristic: a NUL byte in the first 8 KB means binary."""
    return b"\x00" in head[:8192]
