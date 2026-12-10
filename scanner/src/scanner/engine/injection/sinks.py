"""Feature 7: the sink and protection tables, as data. One place to add a library.

A sink is a call that runs or uses its argument in a dangerous way: SQL text, a shell command, a file path, an
outbound URL, a redirect target, an XML document parsed with entities on. Each entry says which argument is the
dangerous one. The code that matches calls against these tables is in js_flows.py / py_flows.py.
"""

from __future__ import annotations

import re

KINDS = ("sql", "nosql", "command", "code", "path", "ssrf", "redirect", "xxe")
ALL = frozenset(KINDS)

# ------------------------------------------------------------------------------------------------ JavaScript
# SQL: receivers whose .query/.raw/... run SQL text (arg 0). Tagged templates (`sql`...``, $queryRaw`...`) pass
# values separately and are never sinks.
JS_SQL_UNSAFE_METHODS = frozenset({"$queryRawUnsafe", "$executeRawUnsafe"})
JS_SQL_RECEIVER = re.compile(r"^(?:sequelize|knex|db|database|pool|client|conn|connection|pg|mysql|sqlite|sql|"
                             r"prisma|Prisma|trx|tx|pgClient|dbClient|connectionPool|mssql)$")
JS_SQL_METHODS = frozenset({"query", "raw", "exec", "execute", "run", "all", "get", "prepare", "unsafe",
                            "queryRaw", "executeRaw", "each", "many", "one", "none", "any", "oneOrNone",
                            "manyOrNone", "result"})
# `get`/`run`/`all`/`each`/`prepare` are SQL only on these receivers (better-sqlite3 / sqlite3), never on `request`
JS_SQL_STRICT_METHODS = frozenset({"get", "run", "all", "each", "prepare", "one", "many", "none", "any", "result",
                                   "oneOrNone", "manyOrNone"})
JS_SQL_STRICT_RECEIVER = re.compile(r"^(?:db|database|sqlite|conn|connection|stmt|pgp|pg)$")

# NoSQL: Mongo methods whose first argument is a filter object.
JS_MONGO_FILTER_METHODS = frozenset({
    "find", "findOne", "findOneAndUpdate", "findOneAndDelete", "findOneAndReplace", "findOneAndRemove",
    "updateOne", "updateMany", "update", "deleteOne", "deleteMany", "remove", "countDocuments", "count", "exists",
    "replaceOne", "distinct"})
JS_MONGO_RECEIVER = re.compile(r"^[A-Z]\w*$|(?:Collection|Col|Coll|Model)$|^(?:collection|coll|col)$")

# Shell
JS_CMD_METHODS = frozenset({"exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync", "fork"})
JS_CMD_RECEIVER = re.compile(r"^(?:child_process|childProcess|cp|proc|shell|shelljs|ChildProcess)$")
JS_CMD_BARE = re.compile(r"^(?:exec|execSync|execAsync|execPromise|execP|execa|execaCommand|execaCommandSync|"
                         r"spawn|spawnSync|execFile|execFileSync)$")
JS_CMD_STRING_FIRST = frozenset({"exec", "execSync", "execAsync", "execPromise", "execP", "execaCommand",
                                 "execaCommandSync"})

# Code
JS_VM_METHODS = frozenset({"runInNewContext", "runInContext", "runInThisContext", "compileFunction", "Script"})

# Files
JS_FS_OPS = frozenset({
    "readFile", "readFileSync", "createReadStream", "writeFile", "writeFileSync", "appendFile", "appendFileSync",
    "unlink", "unlinkSync", "readdir", "readdirSync", "rm", "rmSync", "rmdir", "rmdirSync", "createWriteStream",
    "copyFile", "copyFileSync", "rename", "renameSync", "open", "openSync", "readJson", "readJSON", "readJsonSync",
    "outputFile", "remove", "removeSync", "opendir"})
JS_FS_RECEIVER = re.compile(r"^(?:fs|fsp|fse|fsPromises|promises|fs\.promises|fsExtra|nodeFs)$")
JS_FS_MODULES = re.compile(r"^(?:node:)?(?:fs|fs/promises|fs-extra|graceful-fs)$")
JS_RES = re.compile(r"^(?:res|response|reply|resp|ctx)$")

# Outbound requests
JS_HTTP_BARE = frozenset({"fetch", "axios", "got", "ky", "needle", "superagent", "undiciFetch", "nodeFetch"})
JS_HTTP_RECEIVER = re.compile(r"^(?:axios|got|ky|needle|superagent|http|https|undici|request|client|httpClient|api|"
                              r"instance|axiosInstance)$")
JS_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "request", "options"})

# Redirects
JS_REDIRECT_BARE = frozenset({"redirect", "permanentRedirect"})

# XML with entities on
JS_XML_PARSE = re.compile(r"^(?:parseXmlString|parseXml|parseXmlAsync|fromString|parseString)$")
XML_ENTITIES_ON = re.compile(r"\bnoent\s*:\s*true|XML_PARSE_NOENT|\bNOENT\b|resolve_entities\s*=\s*True|"
                             r"resolveEntities\s*:\s*true")

# Values that end the taint: numbers and booleans.
JS_NUMBER_FUNCS = frozenset({"Number", "parseInt", "parseFloat", "Boolean", "isNaN", "isFinite", "BigInt",
                             "Number.parseInt", "Number.parseFloat", "Number.isInteger", "Number.isNaN",
                             "Math.floor", "Math.round", "Math.ceil", "Math.abs", "Math.max", "Math.min",
                             "Math.trunc", "Date.parse"})
# Methods whose result is a boolean / number, not the string.
JS_BOOL_METHODS = frozenset({"includes", "startsWith", "endsWith", "test", "has", "indexOf", "lastIndexOf",
                             "localeCompare", "every", "some", "search", "isValid", "equals", "compare",
                             "getTime", "valueOf", "size", "findIndex"})
# Names of helpers that look like escaping / sanitising: when we can't read them, the flow needs triage.
LOOKS_PROTECTIVE = re.compile(r"escape|saniti[sz]|clean|quote|purif|whitelist|allowlist|safe|validat|strip",
                              re.IGNORECASE)
# Helpers named like an allowlist check: `isRedirectAllowed(url)`, `isValidHost(u)`.
CHECK_HELPER = re.compile(r"allow|valid|safe|whitelist|trust|permit|approved|accepted", re.IGNORECASE)

# ------------------------------------------------------------------------------------------------ CWE / OWASP / fixes
CWE: dict[str, list[str]] = {
    "sql": ["CWE-89"], "nosql": ["CWE-943"], "command": ["CWE-78"], "code": ["CWE-94", "CWE-95"],
    "path": ["CWE-22"], "ssrf": ["CWE-918"], "redirect": ["CWE-601"], "xxe": ["CWE-611"]}
OWASP: dict[str, list[str]] = {
    "ssrf": ["A10:2021-Server-Side Request Forgery"], "redirect": ["A01:2021-Broken Access Control"],
    "xxe": ["A05:2021-Security Misconfiguration"]}
OWASP_DEFAULT = ["A03:2021-Injection"]
SEVERITY: dict[str, str] = {"command": "critical", "code": "critical", "sql": "high", "nosql": "high",
                            "path": "high", "ssrf": "high", "xxe": "high", "redirect": "medium"}
SHORT: dict[str, str] = {"sql": "SQL", "nosql": "NOSQL", "command": "CMD", "code": "CODE", "path": "PATH",
                         "ssrf": "SSRF", "redirect": "REDIR", "xxe": "XXE"}
PLAIN: dict[str, str] = {
    "sql": "request value runs as SQL", "nosql": "request value changes a database query",
    "command": "request value runs as a shell command", "code": "request value runs as code",
    "path": "request value picks a file", "ssrf": "request value picks a server to call",
    "redirect": "request value picks where the browser goes", "xxe": "request XML parsed with entities on"}
# worst first, for the map's INPUT column
ORDER = ("command", "code", "sql", "nosql", "xxe", "path", "ssrf", "redirect")
