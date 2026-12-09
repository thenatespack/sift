/// The JSON report (schema "sift-report/1"): built for programs and AI agents to act on.
/// Each finding has a stable id, the problem and its fix as separate fields, a CWE for
/// security issues, and the surrounding lines of code so no file has to be opened to
/// understand it. See README.md, "JSON for agents".

pub let SCHEMA = "sift-report/1"

pub struct Options {
  context: int,  // lines of code before and after each finding (0: none)
  limit: int,    // most findings to include (0: all); the rest are counted in `truncated`
  min_sev: model.Sev,
  compact: bool,    // one line instead of indented
  redact: bool,     // mask secret values in snippets and context
  all_files: bool,  // list every file scanned, not just those with exported findings
}

struct Line { line: int, text: str }

struct JsonFinding {
  id: str,
  rule: str,
  category: str,
  severity: str,
  cwe: str,
  file: str,
  line: int,
  title: str,
  fix: str,
  message: str,
  snippet: str,
  context: [Line],
  effort_minutes: int,
  blame: blame.Blame?,  // who last changed the line (git), when known
}

struct JsonFile {
  path: str,
  language: str,
  loc: int,
  functions: int,
  findings: int,
  penalty: int,
}

struct Filters {
  min_severity: str,
  limit: int,
  context: int,
  scope: str,  // what the findings were narrowed to: "since origin/main", a baseline, an author
}

struct JsonSuppression {
  file: str,
  line: int,
  scope: str,    // line, next-line or file
  rules: [str],  // [] means every rule
  reason: str,
  hidden: int,   // findings it hid
}

struct JsonReport {
  schema: str,
  tool: str,
  version: str,
  root: str,
  root_path: str,
  extensions: [str],
  repo_url: str,  // web address of the repository, for commit links ("" if unknown)
  filters: Filters,
  summary: score.Summary,
  files: [JsonFile],
  findings: [JsonFinding],
  truncated: int,
  history: [history.Entry],  // recorded scores, oldest first (.sift/history.jsonl)
  suppressions: [JsonSuppression],  // suppression comments in the scanned files
  rules: {str: JsonRule},  // documentation for the rules behind the findings listed
}

/// Identifies a finding within one run, to look up its stable id.
pub fn key(f: model.Finding): str = "{f.rule}|{f.file}|{f.line}|{f.message}"

/// Stable ids for findings: the rule, the file and the offending line's text (not its
/// number, so ids survive lines moving), numbered when the same line text repeats. `rel`
/// maps display paths to paths from the scanned folder, so ids don't depend on how sift was
/// invoked (`sift .` or `sift /full/path`).
pub fn ids(findings: [model.Finding], rel: {str: str}): {str: str} {
  var seen: {str: int} = {}
  var out: {str: str} = {}
  for f in report.ordered(findings) {
    let file = rel.get(f.file) else f.file
    let base = "{f.rule}:{file}:{f.snippet.trim()}:{if f.line == 0 { f.message } else { "" }}"
    let n = (seen.get(base) else 0) + 1
    seen[base] = n
    out[key(f)] = "{f.rule}-{fnv(base):08x}" + if n > 1 { "-{n}" } else { "" }
  }
  out
}

/// 32-bit FNV-1a: a stable hash, the same on every run and machine.
fn fnv(s: str): int {
  var h = 2166136261
  for b in s.bytes() {
    h = (h ^ b) *% 16777619 & 0xffffffff
  }
  h
}

/// "Problem; what to do" messages split into (title, fix).
pub fn split_message(m: str): (str, str) {
  let k = m.find("; ") else { return (m, "") }
  (m[0..k], m[k + 2..m.len()])
}

/// What to do about a finding, for rules whose message doesn't already say.
pub fn default_fix(rule: str): str = match rule {
  "secret-" + _ => "Revoke and rotate the credential, delete it from the code and git history, and load it from the environment or a secret manager"
  "js-eval" => "Parse the input instead (JSON.parse, an expression parser); never evaluate it"
  "js-new-function" => "Don't build code from strings; use a lookup table or closures"
  "py-tls-off" | "js-tls-off" | "rs-tls-off" =>
    "Turn verification back on; to trust a private CA, configure that CA explicitly"
  "js-weak-hash" => "Use SHA-256, or bcrypt/argon2 for passwords"
  "js-document-write" => "Build DOM nodes or set textContent"
  "js-dangerous-html" => "Render text, or sanitize the HTML first (e.g. DOMPurify)"
  "js-console" | "rs-dbg" | "auk-peek" => "Remove it, or use a logger with levels"
  "js-debugger" => "Remove it"
  "js-empty-catch" | "py-except-pass" => "Handle the error, log it, or let it propagate"
  "py-star-import" => "Import the names you use explicitly"
  "py-global" => "Pass the state in as a parameter or keep it on an object"
  "ts-any" => "Use a precise type, or `unknown` and narrow it"
  "ts-non-null" => "Check for null/undefined explicitly"
  "js-suppression" | "rs-allow" | "py-type-ignore" | "py-noqa" =>
    "Fix the underlying warning, or keep the suppression narrow with a comment saying why"
  "auk-hole" | "rs-todo" => "Implement it, or return an error instead of panicking"
  "rs-unsafe" =>
    "Add a // SAFETY: comment stating the invariants that make it sound, or use a safe API"
  "complexity" => "Extract helper functions and use early returns to cut the number of branches"
  "mixed-indent" => "Pick one style (spaces are the norm) and run a formatter"
  "long-lines" => "Wrap them, or let a formatter do it"
  "debt-" + _ => "Do it, or move it to the issue tracker and delete the note"
  _ => ""
}

fn flush(out: var [char], run: [char]) {
  if run.len() >= 8 {
    out = out + run.take(4) + "****".chars()
  } else {
    out = out + run
  }
}

/// Masks secret-looking values: long tokens keep their first 4 characters, and a password in a
/// URL (`://user:pass@`) is hidden entirely.
fn redact(s: str, url_re: regex.Regex?): str {
  let t = match url_re {
    some(re) => re.replace(s, "$1****@")
    none => s
  }
  var out: [char] = []
  var run: [char] = []
  for c in t.chars() {
    if c.is_alpha() || c.is_digit() || c == '_' || c == '-' || c == '+' || c == '/' || c == '=' {
      run.push(c)
    } else {
      flush(&out, run)
      run = []
      out.push(c)
    }
  }
  flush(&out, run)
  str(out)
}

fn clip(s: str, n: int): str = if s.len() > n { s[0..n] + "…" } else { s }

fn context_of(
  src: model.Source?,
  line: int,
  n: int,
  hidden: {str: bool},
  url_re: regex.Regex?,
): [Line] {
  let s = src else { return [] }
  if n <= 0 || line <= 0 { return [] }
  let lo = max(1, line - n)
  let hi = min(s.lines.len(), line + n)
  (lo..=hi).map(k => {
    let text = clip(s.lines[k - 1].trim_end(), 240)
    Line {
      line: k,
      text: if hidden.contains("{s.path}:{k}") { redact(text, url_re) } else { text },
    }
  })
}

/// A rule's documentation (`sift explain`), sent along with its findings.
pub struct RuleDoc {
  explain: str,  // why it matters
  bad: str,      // an example that fires
  good: str,     // the same code fixed
  help: str,     // all of it as Markdown
}

/// What the JSON report says about a rule.
struct JsonRule { explain: str, bad: str, good: str }

/// Everything a JSON report is built from.
pub struct Input {
  summary: score.Summary,
  findings: [model.Finding],
  srcs: [model.Source],
  funcs_per_file: {str: int},
  cwes: {str: str},               // CWE ids declared by extension rules
  ext_files: [str],
  blames: {str: blame.Blame},
  repo_url: str,
  ids: {str: str},
  scope: str,
  history: [history.Entry],
  suppressions: [ignores.Directive],
  docs: {str: RuleDoc},  // by rule id
}

pub fn render(i: Input, o: Options): str {
  let s = i.summary
  let findings = i.findings
  let srcs = i.srcs
  let funcs_per_file = i.funcs_per_file
  let ext_cwes = i.cwes
  let blames = i.blames
  let id_of = i.ids
  var by_path: {str: model.Source} = {}
  for src in srcs { by_path[src.path] = src }

  // Lines holding secrets are masked wherever they appear: snippets and others' context.
  var hidden: {str: bool} = {}
  if o.redact {
    for f in findings {
      if f.rule.starts_with("secret-") && f.rule != "secret-in-history" {
        hidden["{f.file}:{f.line}"] = true
      }
    }
  }
  let url_re: regex.Regex? = match regex.regex(r"(://[^/\s:@]+:)[^/\s:@]+@") {
    ok(re) => some(re)
    err(_) => none
  }

  let wanted = report.ordered(findings).filter(f => f.sev.rank() >= o.min_sev.rank())
  let kept = if o.limit > 0 { wanted.take(o.limit) } else { wanted }

  var out: [JsonFinding] = []
  for f in kept {
    let id = id_of.get(key(f)) else ids([f], {}).get(key(f)) else f.rule
    let (title, own_fix) = split_message(f.message)
    let fix = if own_fix == "" { default_fix(f.rule) } else { own_fix }
    out.push(
      JsonFinding {
        id,
        rule: f.rule,
        category: f.category.key(),
        severity: f.sev.name(),
        cwe: ext_cwes.get(f.rule) else rules.cwe(f.rule),
        file: f.file,
        line: f.line,
        title,
        fix,
        message: f.message,
        snippet: if (o.redact && f.rule.starts_with("secret-")) ||
          hidden.contains("{f.file}:{f.line}") {
          redact(f.snippet, url_re)
        } else {
          f.snippet
        },
        // A secret from history isn't in today's file: its lines there are something else.
        context: if f.rule == "secret-in-history" {
          []
        } else {
          context_of(by_path.get(f.file), f.line, o.context, hidden, url_re)
        },
        effort_minutes: f.effort,
        blame: blames.get("{f.file}:{f.line}"),
      },
    )
  }

  var counts: {str: (int, int)} = {}
  for f in findings {
    let (c, p) = counts.get(f.file) else (0, 0)
    counts[f.file] = (c + 1, p + f.sev.weight())
  }
  var listed: {str: bool} = {}
  for f in kept { listed[f.file] = true }
  let files = srcs.filter(src => o.all_files || listed.contains(src.path)).map(src => {
    let (c, p) = counts.get(src.path) else (0, 0)
    JsonFile {
      path: src.path,
      language: src.lang.name(),
      loc: score.loc(src),
      functions: funcs_per_file.get(src.path) else 0,
      findings: c,
      penalty: p,
    }
  })

  let r = JsonReport {
    schema: SCHEMA,
    tool: "sift",
    version: report.VERSION,
    root: s.root,
    root_path: s.path,
    extensions: i.ext_files,
    repo_url: i.repo_url,
    filters: Filters {
      min_severity: o.min_sev.name(),
      limit: o.limit,
      context: o.context,
      scope: i.scope,
    },
    summary: s,
    files,
    findings: out,
    truncated: wanted.len() - kept.len(),
    history: i.history,
    rules: {
      var m: {str: JsonRule} = {}
      for id in kept.map(f => f.rule).unique() {
        match i.docs.get(id) {
          some(d) => m[id] = JsonRule { explain: d.explain, bad: d.bad, good: d.good }
          none => {}
        }
      }
      m
    },
    suppressions: if o.compact {
      []
    } else {
      i.suppressions.map(d => JsonSuppression {
        file: d.file,
        line: d.line,
        scope: d.scope,
        rules: d.rules,
        reason: d.reason,
        hidden: d.hidden,
      })
    },
  }
  if o.compact { json.str(r.to_value()) } else { json.pretty(r.to_value()) }
}

test "redaction" {
  let re = regex.regex(r"(://[^/\s:@]+:)[^/\s:@]+@")?
  assert redact(r"""KEY = "AKIAIOSFODNN7EXAMPLE" # aws""", some(re)) ==
    r"""KEY = "AKIA****" # aws"""
  assert redact("db = postgres://admin:s3cr@db.local/x", some(re)) ==
    "db = post****://admin:****@db.local/x"  // errs toward masking
}

test "fnv is stable" {
  assert fnv("") == 2166136261
  assert fnv("a") == 0xe40c292c
}

test "messages split into title and fix" {
  assert split_message("eval() runs code; use a parser") == ("eval() runs code", "use a parser")
  assert split_message("Private key committed") == ("Private key committed", "")
}
