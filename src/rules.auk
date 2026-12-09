/// Line-pattern rules: vulnerabilities, secrets and smells, per language.
///
/// Each rule has a cheap `needle` (a substring that must appear before the regex runs), the
/// regex itself, and whether it matches the raw line (strings included: secrets, SQL) or the
/// scrubbed code (comments and string contents removed: keyword checks). Patterns are matched
/// against the lowercased line when `lower` is set. A line containing any `unless` text is
/// skipped; when `also` is non-empty the lowercased line must contain one of its words.

pub struct Rule {
  id: str,
  langs: [str],  // language names (any case); "code": every non-config language; "*": all
  needle: str,
  pattern: str,
  category: model.Category,
  sev: model.Sev,
  effort: int,
  message: str,
  raw: bool,
  lower: bool,
  unless: [str],
  also: [str],
  not_pattern: str,  // a second regex: a line matching it is skipped
  per_file: bool,    // report once per file, with a count, instead of on every line
  skip_tests: bool,  // don't report in test code
  code_line: bool,   // raw rule, but only on lines with real code (not comments or docstrings)
  justified: str,    // a comment containing this on the line or the 3 above excuses it
  cwe: str,          // CWE id for extension rules (built-ins use cwe() below)
  doc: str,          // `sift explain`: why it matters (built-ins use docs.auk)
  bad: str,          // an example that fires
  good: str,         // the same code fixed
}

pub struct Compiled { rule: Rule, re: regex.Regex, not_re: regex.Regex? }

let PY = ["python"]
let JS = ["javascript", "typescript"]
let TS = ["typescript"]
let AUK = ["auk"]
let RS = ["rust"]
let CODE = ["code"]
let ALL = ["*"]

let SECRET_WORDS = [
  "token",
  "secret",
  "password",
  "passwd",
  "salt",
  "nonce",
  "otp",
  "session",
  "apikey",
  "api_key",
  "csrf",
]

let PLACEHOLDERS = [
  "example",
  "changeme",
  "change_me",
  "xxxx",
  "****",
  "<",
  r"${",
  r"{{",
  "your_",
  "your-",
  "dummy",
  "placeholder",
  "process.env",
  "os.environ",
  "getenv",
  "env.get",
  "redacted",
  "sample",
  "test",
]

fn r(
  id: str,
  langs: [str],
  needle: str,
  pattern: str,
  category: model.Category,
  sev: model.Sev,
  effort: int,
  message: str,
): Rule = Rule {
  id,
  langs,
  needle,
  pattern,
  category,
  sev,
  effort,
  message,
  raw: false,
  lower: false,
  unless: [],
  also: [],
  not_pattern: "",
  per_file: false,
  skip_tests: false,
  code_line: false,
  justified: "",
  cwe: "",
  doc: "",
  bad: "",
  good: "",
}

fn raw(x: Rule): Rule = Rule { raw: true, ..x }
fn lower(x: Rule): Rule = Rule { raw: true, lower: true, ..x }
fn unless(x: Rule, u: [str]): Rule = Rule { unless: u, ..x }
fn also(x: Rule, a: [str]): Rule = Rule { also: a, ..x }
fn not(x: Rule, p: str): Rule = Rule { not_pattern: p, ..x }
fn per_file(x: Rule): Rule = Rule { per_file: true, ..x }
fn skip_tests(x: Rule): Rule = Rule { skip_tests: true, ..x }
fn code_line(x: Rule): Rule = Rule { code_line: true, ..x }
fn justified(x: Rule, by: str): Rule = Rule { justified: by, ..x }

/// Every built-in rule. Raw-text security rules (other than secret detectors, which matter
/// anywhere) skip comments and docstrings, where code examples live.
pub fn all(): [Rule] = base().map(
  x => if x.raw && x.category == Security && !x.id.starts_with("secret-") {
    Rule { code_line: true, ..x }
  } else {
    x
  },
)

fn base(): [Rule] = [
  // ---- Secrets (every file type, raw text) ----
  r(
    "secret-aws-key",
    ALL,
    "AKIA",
    r"(A3T[A-Z0-9]|AKIA|ASIA)[A-Z0-9]{16}",
    Security,
    Critical,
    30,
    "AWS access key ID committed to source",
  ).raw(),
  r(
    "secret-private-key",
    ALL,
    "PRIVATE KEY",
    r"-----BEGIN ([A-Z]+ )?PRIVATE KEY-----",
    Security,
    Critical,
    30,
    "Private key committed to source",
  ).raw(),
  r(
    "secret-github-token",
    ALL,
    "gh",
    r"gh[pousr]_[A-Za-z0-9]{36}",
    Security,
    Critical,
    30,
    "GitHub token committed to source",
  ).raw(),
  r(
    "secret-slack-token",
    ALL,
    "xox",
    r"xox[baprs]-[A-Za-z0-9-]{10,}",
    Security,
    High,
    30,
    "Slack token committed to source",
  ).raw(),
  r(
    "secret-stripe-key",
    ALL,
    "_live_",
    r"(sk|rk)_live_[0-9a-zA-Z]{20,}",
    Security,
    Critical,
    30,
    "Stripe live secret key committed to source",
  ).raw(),
  r(
    "secret-google-key",
    ALL,
    "AIza",
    r"AIza[0-9A-Za-z_\-]{35}",
    Security,
    High,
    30,
    "Google API key committed to source",
  ).raw(),
  r(
    "secret-jwt",
    ALL,
    "eyJ",
    r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
    Security,
    High,
    20,
    "JSON Web Token committed to source",
  ).raw(),
  r(
    "secret-url-credentials",
    ALL,
    "://",
    r"""[a-z][a-z0-9+.\-]*://[^/\s:@'"]+:[^/\s:@'"]{3,}@[a-z0-9]""",
    Security,
    High,
    20,
    "Credentials embedded in a connection URL",
  )
    .lower()
    .unless(PLACEHOLDERS + ["user:pass@", "username:password@"])
    .skip_tests(),
  r(
    "secret-hardcoded",
    CODE,
    "",
    r"""(password|passwd|pwd|secret|api_?key|apikey|access_?token|auth_?token|client_?secret|private_?key)[a-z_]*["']?\s*[:=]\s*["'][^"'\s]{6,}["']""",
    Security,
    High,
    20,
    "Hard-coded credential; load it from the environment or a secret store",
  )
    .lower()
    .unless(PLACEHOLDERS)
    .skip_tests(),
  r(
    "secret-env-file",
    ["config"],
    "",
    r"""^\s*(export\s+)?[a-z0-9_]*(password|passwd|secret|token|api_?key|private_?key)[a-z0-9_]*\s*[=:]\s*["']?[^\s"'$]{6,}""",
    Security,
    High,
    20,
    "Secret value in a config file; keep real values out of version control",
  ).lower().unless(PLACEHOLDERS),

  // ---- Every code language ----
  r(
    "insecure-http",
    ALL,
    "http://",
    r"http://[a-z0-9]",
    Security,
    Low,
    5,
    "Plain-HTTP URL; traffic can be read or altered in transit",
  )
    .lower()
    .code_line()
    .skip_tests()
    .unless([
      "localhost",
      "127.0.0.1",
      "0.0.0.0",
      "example.",
      "www.w3.org",
      "schemas.",
      "xmlns",
      "[::1]",
      "/schema",
      "json-schema.org",
      "spdx.org",
      "purl.org",
      "opensource.org",
      "apache.org/licenses",
    ]),

  // ---- Python ----
  r(
    "py-eval",
    PY,
    "eval",
    r"(^|[^\w.])eval\s*\(",
    Security,
    High,
    30,
    "eval() runs arbitrary code; use ast.literal_eval or a parser",
  ),
  r(
    "py-exec",
    PY,
    "exec",
    r"(^|[^\w.])exec\s*\(",
    Security,
    High,
    30,
    "exec() runs arbitrary code",
  ),
  r(
    "py-pickle",
    PY,
    "pickle",
    r"c?[pP]ickle\.loads?\(",
    Security,
    High,
    30,
    "Unpickling untrusted data can execute code; use JSON",
  ),
  r(
    "py-yaml-load",
    PY,
    "yaml.load",
    r"yaml\.load\(",
    Security,
    High,
    10,
    "yaml.load without SafeLoader can build arbitrary objects; use yaml.safe_load",
  ).raw().unless(["SafeLoader", "BaseLoader"]),
  r(
    "py-shell-true",
    PY,
    "shell",
    r"shell\s*=\s*True",
    Security,
    High,
    20,
    "subprocess with shell=True invites command injection; pass an argument list",
  ),
  r(
    "py-os-system",
    PY,
    "os.",
    r"os\.(system|popen)\(",
    Security,
    High,
    20,
    "os.system/os.popen run through the shell; use subprocess with an argument list",
  ),
  r(
    "py-weak-hash",
    PY,
    "hashlib",
    r"hashlib\.(md5|sha1)\(",
    Security,
    Medium,
    10,
    "MD5/SHA-1 are broken for security use; use SHA-256 or a password hash (bcrypt/argon2)",
  ).unless(["usedforsecurity=False"]),
  r(
    "py-tls-off",
    PY,
    "verify",
    r"verify\s*=\s*False",
    Security,
    High,
    10,
    "TLS certificate verification disabled",
  ),
  r(
    "py-sql-format",
    PY,
    "execute",
    r"""execute(many)?\(\s*(f["']|["'][^"']*["']\s*(%|\+|\.format))""",
    Security,
    High,
    30,
    "SQL built with string formatting; use parameterized queries",
  ).raw(),
  r(
    "py-debug",
    PY,
    "DEBUG",
    r"^\s*DEBUG\s*=\s*True",
    Security,
    Low,
    5,
    "DEBUG enabled; make sure it is off in production",
  ),
  r(
    "py-breakpoint",
    PY,
    "",
    r"^\s*(breakpoint\(\)|(import\s+i?pdb\s*;\s*)?i?pdb\.set_trace\(\))\s*$",
    Smell,
    Medium,
    1,
    "Debugger breakpoint left in code: the program stops here waiting for input",
  ),
  r(
    "py-mktemp",
    PY,
    "mktemp",
    r"tempfile\.mktemp\(",
    Security,
    Medium,
    10,
    "tempfile.mktemp is race-prone; use mkstemp or NamedTemporaryFile",
  ),
  r(
    "py-insecure-random",
    PY,
    "random.",
    r"(^|[^\w.])random\.(random|randint|choice|randrange|getrandbits)\(",
    Security,
    Medium,
    10,
    "The random module is predictable; use secrets for tokens and passwords",
  ).also(SECRET_WORDS).skip_tests(),
  r(
    "py-assert-auth",
    PY,
    "assert",
    r"^\s*assert\s.*(auth|permission|is_admin|logged_in)",
    Security,
    Medium,
    10,
    "assert is stripped with -O; don't use it for security checks",
  ).raw(),
  r(
    "py-bare-except",
    PY,
    "except",
    r"^\s*except\s*:",
    Smell,
    Medium,
    5,
    "Bare except also catches KeyboardInterrupt and SystemExit; catch specific exceptions",
  ),
  r(
    "py-except-pass",
    PY,
    "pass",
    r"except[^:]*:\s*pass\s*$",
    Smell,
    Medium,
    5,
    "Exception silently swallowed",
  ),
  r(
    "py-mutable-default",
    PY,
    "def ",
    r"def\s+\w+\s*\(.*=\s*(\[\]|\{\}|list\(\)|dict\(\)|set\(\))",
    Smell,
    Medium,
    5,
    "Mutable default argument is shared between calls; default to None",
  ),
  r(
    "py-star-import",
    PY,
    "import",
    r"^\s*from\s+\S+\s+import\s+\*",
    Smell,
    Low,
    5,
    "Wildcard import hides where names come from",
  ),
  r(
    "py-global",
    PY,
    "global",
    r"^\s*global\s",
    Smell,
    Low,
    10,
    "Global state makes code hard to test and reason about",
  ),
  r(
    "py-type-ignore",
    PY,
    "type: ignore",
    r"type:\s*ignore",
    Debt,
    Low,
    5,
    "Type checking suppressed",
  ).raw(),
  r("py-noqa", PY, "noqa", r"#\s*noqa", Debt, Info, 2, "Linter warning suppressed").raw(),

  // ---- JavaScript / TypeScript ----
  r(
    "js-eval",
    JS,
    "eval",
    r"(^|[^\w.#$])eval\s*\(",
    Security,
    High,
    30,
    "eval() runs arbitrary code",
  ),
  r(
    "js-new-function",
    JS,
    "Function",
    r"new\s+Function\s*\(",
    Security,
    High,
    30,
    "new Function() is eval in disguise",
  ),
  r(
    "js-string-timer",
    JS,
    "set",
    r"""set(Timeout|Interval)\(\s*["'`]""",
    Security,
    Medium,
    10,
    "setTimeout/setInterval with a string evaluates code; pass a function",
  ).raw(),
  r(
    "js-inner-html",
    JS,
    "HTML",
    r"\.(innerHTML|outerHTML)\s*\+?=",
    Security,
    Medium,
    15,
    "Assigning HTML invites XSS; use textContent or sanitize",
  ),
  r(
    "js-document-write",
    JS,
    "document.write",
    r"document\.write(ln)?\(",
    Security,
    Medium,
    15,
    "document.write invites XSS",
  ),
  r(
    "js-dangerous-html",
    JS,
    "dangerouslySetInnerHTML",
    r"dangerouslySetInnerHTML",
    Security,
    Medium,
    15,
    "dangerouslySetInnerHTML invites XSS unless the HTML is sanitized",
  ),
  r(
    "js-exec",
    JS,
    "exec",
    r"(^|[^\w.#$])exec(Sync)?\(|child_process\.exec",
    Security,
    High,
    20,
    "Shell command execution; use execFile/spawn with an argument list",
  ),
  r(
    "js-tls-off",
    JS,
    "",
    r"rejectunauthorized\s*:\s*false|node_tls_reject_unauthorized",
    Security,
    High,
    10,
    "TLS certificate verification disabled",
  ).lower(),
  r(
    "js-weak-hash",
    JS,
    "createHash",
    r"""createHash\(\s*["'](md5|sha1)["']""",
    Security,
    Medium,
    10,
    "MD5/SHA-1 are broken for security use",
  ).raw(),
  r(
    "js-sql-concat",
    JS,
    "",
    r"""\.(query|execute|raw)\(\s*(["'][^"']*["']\s*\+|`[^`]*\$\{)""",
    Security,
    High,
    30,
    "SQL built from strings; use parameterized queries",
  ).raw(),
  r(
    "js-insecure-random",
    JS,
    "Math.random",
    r"Math\.random\(",
    Security,
    Medium,
    10,
    "Math.random is predictable; use crypto.getRandomValues/randomBytes for secrets",
  ).also(SECRET_WORDS).skip_tests(),
  r(
    "js-postmessage-any",
    JS,
    "postMessage",
    r"""postMessage\(.*,\s*["']\*["']""",
    Security,
    Medium,
    10,
    "postMessage to any origin ('*') can leak data",
  ).raw(),
  r(
    "js-token-storage",
    JS,
    "localstorage",
    r"""localstorage\.setitem\(\s*["'][^"']*(token|jwt|auth|session)""",
    Security,
    Medium,
    15,
    "Tokens in localStorage are readable by any injected script; prefer httpOnly cookies",
  ).lower(),
  r(
    "js-loose-eq",
    JS,
    "=",
    r"[^=!<>]==[^=]|!=[^=]",
    Smell,
    Low,
    2,
    "Loose equality coerces types; use === / !==",
  ),
  r(
    "js-var",
    JS,
    "var",
    r"(^|[^\w.$])var\s",
    Smell,
    Low,
    2,
    "var is function-scoped; use let or const",
  ),
  r(
    "js-console",
    JS,
    "console.",
    r"console\.(log|debug|trace)\(",
    Smell,
    Info,
    1,
    "Leftover console logging",
  ).skip_tests(),
  r(
    "js-debugger",
    JS,
    "debugger",
    r"(^|[^\w.])debugger\s*;?\s*$",
    Smell,
    Medium,
    1,
    "debugger statement left in code",
  ),
  r(
    "js-empty-catch",
    JS,
    "catch",
    r"catch\s*(\([^)]*\))?\s*\{\s*\}",
    Smell,
    Medium,
    5,
    "Empty catch block swallows errors",
  ),
  r(
    "ts-any",
    TS,
    "any",
    r":\s*any(\W|$)|<any>|\sas\s+any(\W|$)",
    Smell,
    Low,
    5,
    "`any` turns off type checking",
  ),
  r("ts-non-null", TS, "!", r"\w!\.", Smell, Info, 2, "Non-null assertion hides a possible null"),
  r(
    "js-suppression",
    JS,
    "",
    r"@ts-ignore|@ts-nocheck|@ts-expect-error|eslint-disable",
    Debt,
    Low,
    5,
    "Type checker or linter suppressed",
  ).raw(),

  // ---- Auk ----
  r(
    "auk-hole",
    AUK,
    "??",
    r"\?\?",
    Debt,
    Medium,
    30,
    "Unfilled ?? hole: panics if reached and blocks `auk build`",
  ),
  r(
    "auk-unwrap",
    AUK,
    "!",
    r"[\w\)\]]!(\.|\s*$|\s*[,\)\]])",
    Smell,
    Low,
    5,
    "Postfix ! panics on a missing value or error; handle it with ? or else",
  )
    .unless(["fn ", "extern "])
    .not(r":\s*[\w.\[\]<>?]+!\s*($|[,)=\]])")
    .skip_tests(),
  r(
    "auk-peek",
    AUK,
    "peek",
    r"(^|[^\w.])peek\s",
    Smell,
    Low,
    1,
    "peek debugging output left in code",
  ),
  r(
    "auk-ffi",
    AUK,
    "extern",
    r"^\s*(pub\s+)?extern\s+fn",
    Security,
    Low,
    15,
    "C bindings through FFI: no memory safety, and a crash in C can't be caught; review them",
  ).per_file(),
  r(
    "auk-shell",
    AUK,
    "proc.run",
    r"""proc\.run\(\s*["](sh|bash|zsh|/bin/sh|/bin/bash|cmd)["]""",
    Security,
    High,
    20,
    "Command run through a shell; injection risk if any argument comes from input",
  ).raw(),
  r(
    "auk-plain-tcp",
    AUK,
    "net.tcp",
    r"net\.tcp\(",
    Security,
    Low,
    10,
    "Unencrypted TCP connection; use net.tls for anything sensitive",
  ),
  r(
    "auk-insecure-random",
    AUK,
    "rand.",
    r"rand\.(int|float|choice|shuffle)\(",
    Security,
    Medium,
    10,
    "rand's fast generator is predictable; use rand.bytes for secrets",
  ).also(SECRET_WORDS).skip_tests(),
  // ---- Rust ----
  r(
    "rs-unsafe",
    RS,
    "unsafe",
    r"(^|[^\w])unsafe\s*(\{|impl\s)",
    Security,
    Low,
    15,
    "unsafe block without a // SAFETY: comment explaining why it is sound",
  )
    .justified("SAFETY")
    .skip_tests(),
  r(
    "rs-transmute",
    RS,
    "transmute",
    r"(^|[^\w])transmute(::<[^>]*>)?\s*\(",
    Security,
    Medium,
    20,
    "mem::transmute reinterprets bits with no checks; prefer from_ne_bytes, casts or bytemuck",
  ),
  r(
    "rs-static-mut",
    RS,
    "static",
    r"(^|[^\w])static\s+mut\s",
    Security,
    Medium,
    20,
    "static mut invites data races and is unsound to reference; use atomics, Mutex, OnceLock or thread_local!",
  ),
  r(
    "rs-shell",
    RS,
    "Command::new",
    r"""Command::new\(\s*"(sh|bash|zsh|cmd\.exe|powershell|pwsh|/bin/sh|/bin/bash)["]""",
    Security,
    High,
    20,
    "Command run through a shell; injection risk if any argument comes from input. Run the program directly",
  ).raw().skip_tests(),
  r(
    "rs-tls-off",
    RS,
    "danger",
    r"danger_accept_invalid_(certs|hostnames)\(\s*true\s*\)|SslVerifyMode::NONE|dangerous\(\)\.set_certificate_verifier",
    Security,
    High,
    10,
    "TLS certificate or hostname verification disabled",
  ),
  r(
    "rs-sql-format",
    RS,
    "format!",
    r"(query|query_as|query_scalar|execute|prepare|batch_execute|sql_query)\w*\(\s*&?format!\(",
    Security,
    High,
    30,
    "SQL built with format!; bind parameters instead (query(..).bind(..), params![])",
  ),
  r(
    "rs-weak-hash",
    RS,
    "",
    r"(^|[^\w])(md5::|Md5::|md-5|Sha1::|sha1::|sha1_smol::)",
    Security,
    Medium,
    10,
    "MD5/SHA-1 are broken for security use; use SHA-256 or a password hash (argon2/bcrypt)",
  ),
  r(
    "rs-unwrap",
    RS,
    "unwrap",
    r"\.unwrap\(\)",
    Smell,
    Low,
    5,
    "unwrap() panics on None/Err; use ?, a match, or expect() with a reason",
  ).skip_tests(),
  r(
    "rs-panic",
    RS,
    "panic!",
    r"(^|[^\w])panic!\s*\(",
    Smell,
    Low,
    5,
    "panic! in library or service code takes the thread down; return a Result",
  ).skip_tests(),
  r(
    "rs-todo",
    RS,
    "",
    r"(^|[^\w])(todo|unimplemented)!\s*\(",
    Debt,
    Medium,
    30,
    "todo!/unimplemented! panics if reached",
  ),
  r(
    "rs-dbg",
    RS,
    "dbg!",
    r"(^|[^\w])dbg!\s*\(",
    Smell,
    Low,
    1,
    "dbg! debugging output left in code",
  ),
  r(
    "rs-allow",
    RS,
    "allow(",
    r"#!?\[allow\(",
    Debt,
    Info,
    2,
    "Compiler or Clippy lint suppressed",
  ).raw(),
  r(
    "rs-mem-forget",
    RS,
    "forget",
    r"mem::forget\(",
    Smell,
    Low,
    10,
    "mem::forget leaks the value and skips its destructor; use ManuallyDrop if intended",
  ),
]

/// Compiles every rule's pattern; a bad pattern is reported and skipped.
pub fn compile(defs: [Rule]): [Compiled] {
  var out: [Compiled] = []
  for x in defs {
    let not_re = if x.not_pattern == "" {
      none
    } else {
      match regex.regex(x.not_pattern) {
        ok(n) => some(n)
        err(e) => {
          eprint("sift: rule {x.id} has a bad exclusion pattern: {e.message()}")
          none
        }
      }
    }
    match regex.regex(x.pattern) {
      ok(re) => out.push(Compiled { rule: x, re, not_re })
      err(e) => eprint("sift: rule {x.id} has a bad pattern: {e.message()}")
    }
  }
  out
}

/// Whether a rule's language list covers a language.
pub fn applies(langs: [str], lang: model.Lang): bool {
  let n = lang.name().lower()
  langs.any(l => {
    let x = l.lower()
    x == "*" || x == n || (x == "code" && !(lang is model.Config))
  })
}

/// Runs the compiled rules over one file.
pub fn check(src: model.Source, compiled: [Compiled]): [model.Finding] {
  let mine = compiled.filter(c => applies(c.rule.langs, src.lang))
  var out: [model.Finding] = []
  var once: {str: int} = {}  // per-file rules: index of their finding in `out`
  var counts: {str: int} = {}
  for i in 0..src.lines.len() {
    let line = src.lines[i]
    if line.byte_len() > 2000 { continue }  // minified or generated
    let code = src.code[i]
    let in_test = src.tests.get(i) else false
    var low = ""
    for c in mine {
      let x = c.rule
      if x.skip_tests && in_test { continue }
      if x.code_line &&
        (code.trim() == "" ||
          (x.needle != "" && src.comments[i].lower().contains(x.needle.lower()))) {
        continue
      }
      if x.justified != "" &&
        (0..4).any(k => i - k >= 0 && src.comments[i - k].contains(x.justified)) {
        continue
      }
      let text = if x.raw { line } else { code }
      if text.trim() == "" { continue }
      if x.needle != "" &&
        !text.contains(x.needle) &&
        !(x.lower && text.lower().contains(x.needle.lower())) {
        continue
      }
      if low == "" { low = line.lower() }
      if x.unless.any(u => line.contains(u) || low.contains(u.lower())) { continue }
      if x.also.len() > 0 && !x.also.any(w => low.contains(w)) { continue }
      let subject = if x.lower { text.lower() } else { text }
      if c.re.is_match(subject) &&
        !(c.not_re is some(_) && (c.not_re?.is_match(subject) else false)) {
        if x.per_file {
          counts[x.id] = (counts.get(x.id) else 0) + 1
          if once.contains(x.id) { continue }
          once[x.id] = out.len()
        }
        out.push(model.Finding {
          rule: x.id,
          category: x.category,
          sev: x.sev,
          file: src.path,
          line: i + 1,
          message: x.message,
          snippet: line.trim(),
          effort: x.effort,
        })
      }
    }
  }
  // Per-file rules: say how many lines matched.
  for id, k in once {
    let n = counts.get(id) else 1
    if n > 1 {
      let f = out[k]
      out[k] = model.Finding {
        message: "{f.message} ({n} in this file; first shown)",
        effort: f.effort + n,
        ..f,
      }
    }
  }
  out
}

/// The CWE (Common Weakness Enumeration) id for a security rule, or "".
pub fn cwe(rule: str): str = match rule {
  "secret-" + _ => "CWE-798"
  "py-eval" | "py-exec" | "js-eval" | "js-new-function" | "js-string-timer" => "CWE-95"
  "py-shell-true" | "py-os-system" | "js-exec" | "auk-shell" | "rs-shell" => "CWE-78"
  "py-sql-format" | "js-sql-concat" | "rs-sql-format" => "CWE-89"
  "py-pickle" | "py-yaml-load" => "CWE-502"
  "py-tls-off" | "js-tls-off" | "rs-tls-off" => "CWE-295"
  "py-weak-hash" | "js-weak-hash" | "rs-weak-hash" => "CWE-328"
  "py-insecure-random" | "js-insecure-random" | "auk-insecure-random" => "CWE-338"
  "js-inner-html" | "js-document-write" | "js-dangerous-html" => "CWE-79"
  "insecure-http" | "auk-plain-tcp" => "CWE-319"
  "py-debug" => "CWE-489"
  "py-mktemp" => "CWE-377"
  "py-assert-auth" => "CWE-617"
  "js-token-storage" => "CWE-922"
  "js-postmessage-any" => "CWE-345"
  "rs-unsafe" | "auk-ffi" => "CWE-119"
  "rs-transmute" => "CWE-843"
  "rs-static-mut" => "CWE-362"
  _ => ""
}

test "cwe ids" {
  assert cwe("secret-aws-key") == "CWE-798"
  assert cwe("rs-sql-format") == "CWE-89"
  assert cwe("long-function") == ""
}
