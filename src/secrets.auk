/// Secrets beyond known key formats: random-looking values assigned to secret-sounding names
/// (entropy), and secrets that were committed once and are still in git history.

/// Shannon entropy in bits per character.
pub fn entropy(s: str): float {
  if s.len() == 0 { return 0.0 }
  var counts: {str: int} = {}
  for c in s.chars() { counts["{c}"] = (counts.get("{c}") else 0) + 1 }
  let n = float(s.len())
  var h = 0.0
  for _, k in counts {
    let p = float(k) / n
    h -= p * p.log2()
  }
  h
}

let NAMES = [
  "secret",
  "token",
  "passw",
  "pwd",
  "apikey",
  "api_key",
  "api-key",
  "auth",
  "credential",
  "private",
  "access_key",
  "accesskey",
  "signing",
  "key",
]

// Values that look random but are routinely committed on purpose.
let NOT_SECRETS = [
  "sha",
  "hash",
  "checksum",
  "integrity",
  "digest",
  "fingerprint",
  "commit",
  "revision",
  "version",
  "uuid",
  "guid",
  "public",
  "pubkey",
  "example",
  "sample",
  "placeholder",
  "dummy",
  "changeme",
  "your",
  "xxxx",
  "redacted",
  "fake",
  "test",
]

/// A matched value without its quotes, `=` or `:`.
fn unwrap(m: str): str {
  let cs = m.chars()
  let junk = (c: char) => c == '"' || c == '\'' || c == '`' || c == '=' || c == ':' || c.is_space()
  var a = 0
  var b = cs.len()
  while a < b && junk(cs[a]) { a += 1 }
  while b > a && junk(cs[b - 1]) { b -= 1 }
  m[a..b]
}

fn hex(s: str): bool = s.chars().all(c => c.is_digit(16))

/// Whether a value looks like a random secret: long, mixed, and high in entropy.
/// A run of 8 characters that appears twice: typed or generated filler, not a random key.
fn repeats(v: str): bool {
  if v.len() < 16 { return false }
  for i in 0..v.len() - 8 {
    if v[i + 1..v.len()].contains(v[i..i + 8]) { return true }
  }
  false
}

/// Words joined by `_` or `-` ("D_the_aarch64_system_model"): an identifier.
fn wordy(v: str): bool {
  let parts = v.replace("-", "_").split("_").filter(p => p != "")
  parts.len() >= 3 &&
    parts.filter(
      p => p.len() >= 2 && p.chars().all(c => c.is_alpha() || c.is_digit()) && p.lower() == p,
    ).len() *
      2 >=
      parts.len()
}

/// A CamelCase name, maybe with a number at the end: `NewEncapsulationKey768`.
fn identifier(v: str): bool {
  var n = v.len()
  while n > 0 && v[n - 1..n].chars()[0].is_digit() { n -= 1 }
  let name = v[0..n]
  if name.len() < 8 || !name.chars().all(c => c.is_alpha()) || v.len() - n > 5 { return false }
  // Words: each capital starts one; names have few, each at least two letters long.
  let caps = name.chars().filter(c => c.upper() == c).len()
  caps >= 2 && name.len() >= caps * 3
}

pub fn random_looking(v: str): bool {
  if v.len() < 20 || v.len() > 256 || repeats(v) || wordy(v) || identifier(v) { return false }
  let cs = v.chars()
  let digits = cs.any(c => c.is_digit())
  let letters = cs.any(c => c.is_alpha())
  if !digits || !letters { return false }
  if hex(v.replace("-", "")) {
    // Hex: long enough to be a key, and not a UUID (8-4-4-4-12).
    v.len() >= 32 && !(v.len() == 36 && v.split("-").len() == 5) && entropy(v) >= 3.0
  } else {
    let upper = cs.any(c => c.is_alpha() && c.upper() == c && c.lower() != c)
    let lower = cs.any(c => c.is_alpha() && c.lower() == c && c.upper() != c)
    upper && lower && entropy(v) >= 3.8
  }
}

/// Quoted values, and unquoted values at the end of `KEY=value` / `key: value` lines.
let VALUE_RES = [r"""["'`]([A-Za-z0-9+/=_\-]{20,})["'`]""", r"[=:]\s*([A-Za-z0-9+/=_\-]{20,})\s*$"]

/// High-entropy values assigned to secret-sounding names, in one file.
pub fn entropy_findings(src: model.Source): [model.Finding] {
  var res: [regex.Regex] = []
  for p in VALUE_RES {
    match regex.regex(p) {
      ok(re) => res.push(re)
      err(_) => {}
    }
  }
  var out: [model.Finding] = []
  for i in 0..src.lines.len() {
    let line = src.lines[i]
    if line.byte_len() > 1000 || (src.tests.get(i) else false) { continue }
    let low = line.lower()
    if !NAMES.any(n => low.contains(n)) { continue }
    for re in res {
      var hit = false
      for m in re.find_all(line) {
        // The match includes its delimiters; keep the value itself.
        let v = unwrap(m)
        let at = line.find(v) else 0
        let before = low[max(0, at - 30)..at]  // the name sits just before its value
        if NAMES.any(n => before.contains(n)) &&
          !NOT_SECRETS.any(w => before.contains(w) || v.lower().contains(w)) &&
          random_looking(v) {
          out.push(model.Finding {
            rule: "secret-high-entropy",
            category: model.Security,
            sev: model.High,
            file: src.path,
            line: i + 1,
            message: "Random-looking value assigned to a secret-sounding name; move it to an environment variable or a secret manager, and rotate it",
            snippet: line.trim(),
            effort: 30,
          })
          hit = true
          break
        }
      }
      if hit { break }
    }
  }
  out
}

/// Secrets found in git history that are no longer in the code, with the commits that added
/// them (keyed "file:line", like blame).
pub struct Past { findings: [model.Finding], blames: {str: blame.Blame}, commits: int }

/// Scans the lines added by the last `max_commits` commits (all branches) under `rel` for
/// secrets. `present` holds the secret lines still in the code (trimmed), which the normal
/// scan reports already.
pub fn history(
  top: str,
  rel: str,
  max_commits: int,
  compiled: [rules.Compiled],
  specs: [model.LangSpec],
  present: [str],
): Past uses proc {
  let secret_rules = compiled.filter(c => c.rule.id.starts_with("secret-"))
  let out = proc.run("git", [
    "-C",
    top,
    "log",
    "--all",
    "-p",
    "--no-color",
    "--no-ext-diff",
    "--unified=0",
    "--max-count={max_commits}",
    "--format=@@@%H%x09%an%x09%ae%x09%at%x09%s",
    "--",
    if rel == "" { "." } else { rel },
  ]) else {
    return Past { findings: [], blames: {}, commits: 0 }
  }

  var found: {str: (model.Finding, blame.Blame)} = {}
  var commits = 0
  var commit = blame.Blame { commit: "", sha: "", author: "", email: "", date: "", summary: "" }
  var file = ""
  var line_no = 0
  var added: [str] = []
  var numbers: [int] = []

  for l in out.split("\n") {
    if l.starts_with("@@@") {
      for (k, f) in chunk(file, added, numbers, specs, secret_rules, present) {
        found[k] = (f, commit)
      }
      file = ""
      added = []
      numbers = []
      commits += 1
      let p = l[3..l.len()].split("\t")
      let sha = p.get(0) else ""
      commit = blame.Blame {
        commit: if sha.len() >= 8 { sha[0..8] } else { sha },
        sha,
        author: p.get(1) else "",
        email: p.get(2) else "",
        date: blame.date(int.parse(p.get(3) else "0") else 0),
        summary: p.get(4) else "",
      }
    } else if l.starts_with("+++ ") {
      for (k, f) in chunk(file, added, numbers, specs, secret_rules, present) {
        found[k] = (f, commit)
      }
      added = []
      numbers = []
      file = if l == "+++ /dev/null" {
        ""
      } else {
        l[4..l.len()].strip_prefix("b/") else l[4..l.len()]
      }
    } else if l.starts_with("@@ ") {
      let w = l.split(" ").find(w => w.starts_with("+")) else "+0"
      let plus = w[1..w.len()]
      line_no = int.parse(plus.split(",")[0]) else 0
    } else if l.starts_with("+") && file != "" {
      added.push(l[1..l.len()])
      numbers.push(line_no)
      line_no += 1
    }
  }
  for (k, f) in chunk(file, added, numbers, specs, secret_rules, present) { found[k] = (f, commit) }

  var blames: {str: blame.Blame} = {}
  var fs_: [model.Finding] = []
  for _, (f, b) in found {
    fs_.push(f)
    blames["{f.file}:{f.line}"] = b
  }
  Past { findings: fs_, blames, commits }
}

/// Secrets in the lines one commit added to one file, keyed by rule and line text.
fn chunk(
  file: str,
  added: [str],
  numbers: [int],
  specs: [model.LangSpec],
  secret_rules: [rules.Compiled],
  present: [str],
): [(str, model.Finding)] {
  if file == "" || added.len() == 0 || walk.skipped(file) { return [] }
  let lang = walk.lang_of(file, specs) else { return [] }
  let src = model.Source {
    path: file,
    lang,
    lines: added,
    code: added,
    comments: added.map(_ => ""),
    tests: added.map(_ => walk.is_test_path(file)),
  }
  var out: [(str, model.Finding)] = []
  for f in rules.check(src, secret_rules) + entropy_findings(src) {
    let text = f.snippet.trim()
    if present.contains(text) { continue }
    out.push(
      (
        "{f.rule}|{text}",
        model.Finding {
          rule: "secret-in-history",
          line: numbers[f.line - 1],
          message: "{title(f.message)}, still in git history (removed from the code, but every clone has it); revoke and rotate it: deleting it doesn't make it secret again",
          effort: 45,
          ..f,
        },
      ),
    )
  }
  out
}

fn title(m: str): str = m.split("; ").first() else m

test "entropy" {
  assert entropy("aaaa") == 0.0
  assert entropy("abcd") == 2.0
}

test "names aren't random" {
  assert identifier("NewEncapsulationKey768")
  assert !random_looking("NewEncapsulationKey1024")
  assert !identifier("aB3xK9pQ2mL7vN4wR8tY")
}

test "random-looking values" {
  assert random_looking("q8Zr2LkP0vXw7Nd3Hs9TgB4m")
  assert random_looking("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b")
  assert !random_looking("thisIsJustALongVariableName")           // no digits
  assert !random_looking("550e8400-e29b-41d4-a716-446655440000")  // a UUID
  assert !random_looking("short1A")
  assert !random_looking("12ab34cd45aabbccdd6712ab34cd45aabbccdd67")  // repeated filler
  assert !random_looking("D_the_aarch64_system_level_programmers_model")
}

test "entropy findings need a secret-sounding name" {
  let mk = (lines: [str]) => model.Source {
    path: "app.py",
    lang: model.Python,
    lines,
    code: lines,
    comments: lines.map(_ => ""),
    tests: lines.map(_ => false),
  }
  assert entropy_findings(mk(["API_TOKEN = \"q8Zr2LkP0vXw7Nd3Hs9TgB4m\""])).len() == 1
  assert entropy_findings(mk(["STRIPE_KEY=q8Zr2LkP0vXw7Nd3Hs9TgB4m"])).len() == 1
  assert entropy_findings(mk(["label = \"q8Zr2LkP0vXw7Nd3Hs9TgB4m\""])).len() == 0
  assert entropy_findings(
    mk([
      "the authentication key registers are described in a long note, id = \"q8Zr2LkP0vXw7Nd3Hs9TgB4m\"",
    ]),
  ).len() ==
    0
  assert entropy_findings(
    mk(["commit_sha = \"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b\""]),
  ).len() ==
    0
  assert entropy_findings(mk(["token = \"your-token-goes-here-123ABC\""])).len() == 0
}
