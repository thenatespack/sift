/// Extensions: TOML files that add languages, add or replace rules, and disable rules, with
/// no rebuild. Sift loads, in order:
///   1. ~/.config/sift/extensions/*.toml        (yours, for every project; $XDG_CONFIG_HOME)
///   2. <scanned folder>/.sift/extensions/*.toml (the project's own)
///   3. each --ext <file or folder>
/// A later file's rule replaces an earlier rule (or a built-in) with the same id, and a later
/// language with the same name replaces an earlier one. See README.md, "Extensions".

pub struct Registry {
  langs: [model.LangSpec],
  rules: [rules.Rule],
  disabled: [str],  // rule ids switched off
  files: [str],     // extension files loaded
  bundled: [str],   // built-in extensions loaded (bundled.auk)
  errors: [str],    // problems found, one per line, with the file name
  rules_from: {str: str},  // rule id -> the extension that defined it
}

pub let EMPTY = Registry {
  langs: [],
  rules: [],
  disabled: [],
  files: [],
  bundled: [],
  errors: [],
  rules_from: {},
}

// ---- Reading TOML values, with defaults and clear errors ----

pub fn get_str(m: {str: Value}, k: str, d: str): str! = match m.get(k) {
  none => d
  some(Value.Str(s)) => s
  some(_) => fail("`{k}` must be a string")
}

pub fn get_strs(m: {str: Value}, k: str): [str]! = match m.get(k) {
  none => []
  some(Value.Str(s)) => [s]
  some(Value.List(xs)) => {
    var out: [str] = []
    for x in xs {
      match x {
        Value.Str(s) => out.push(s)
        _ => return fail("`{k}` must be a list of strings")
      }
    }
    out
  }
  some(_) => fail("`{k}` must be a list of strings")
}

pub fn get_int(m: {str: Value}, k: str, d: int): int! = match m.get(k) {
  none => d
  some(Value.Int(n)) => n
  some(_) => fail("`{k}` must be a whole number")
}

pub fn get_bool(m: {str: Value}, k: str, d: bool): bool! = match m.get(k) {
  none => d
  some(Value.Bool(b)) => b
  some(_) => fail("`{k}` must be true or false")
}

pub fn get_table(m: {str: Value}, k: str): {str: Value}! = match m.get(k) {
  none => {}
  some(Value.Map(t)) => t
  some(_) => fail("`[{k}]` must be a table")
}

pub fn check_keys(m: {str: Value}, allowed: [str], what: str): ()! {
  for k in m.keys() {
    if !allowed.contains(k) {
      return fail("unknown key `{k}` in {what} (allowed: {allowed.join(", ")})")
    }
  }
}

// ---- Languages ----

let LANG_KEYS = [
  "name",
  "extensions",
  "line_comment",
  "block_comment",
  "strings",
  "multiline_strings",
  "raw_strings",
  "decisions",
  "functions",
  "self_params",
  "test_files",
]

fn language(m: {str: Value}, file: str): model.LangSpec! {
  check_keys(m, LANG_KEYS, "[language]")?
  let name = get_str(m, "name", "")?
  if name == "" { return fail("[language] needs a `name`") }
  let builtin = ["python", "javascript", "typescript", "auk", "rust", "config"]
  if builtin.contains(name.lower()) { return fail("`{name}` is built in; pick another name") }
  let exts = get_strs(m, "extensions")?
  if exts.len() == 0 { return fail("language `{name}` needs `extensions`, e.g. [\".go\"]") }
  let block = get_strs(m, "block_comment")?
  if block.len() != 0 && block.len() != 2 {
    return fail("`block_comment` must be two strings: an opener and a closer, e.g. [\"/*\", \"*/\"]")
  }
  let fns = get_table(m, "functions")?
  check_keys(fns, ["pattern", "name_group", "body"], "[language.functions]")?
  let pattern = get_str(fns, "pattern", "")?
  if pattern != "" {
    match regex.regex(pattern) {
      ok(_) => {}
      err(e) => return fail("functions.pattern: {e.message()}")
    }
  }
  let body = get_str(fns, "body", "braces")?
  if body != "braces" && body != "indent" {
    return fail("functions.body must be \"braces\" or \"indent\"")
  }
  let quotes = get_strs(m, "strings")?
  model.LangSpec {
    name,
    extensions: exts,
    line_comment: get_str(m, "line_comment", "")?,
    block_open: block.get(0) else "",
    block_close: block.get(1) else "",
    quotes: if m.contains("strings") { quotes } else { ["\"", "'"] },
    multiline: get_strs(m, "multiline_strings")?,
    raw: get_strs(m, "raw_strings")?,
    decisions: get_strs(m, "decisions")?,
    fn_pattern: pattern,
    fn_group: get_int(fns, "name_group", 1)?,
    body,
    self_params: get_strs(m, "self_params")?,
    test_files: get_strs(m, "test_files")?,
    source: file,
  }
}

// ---- Rules ----

let RULE_KEYS = [
  "id",
  "languages",
  "pattern",
  "needle",
  "match",
  "category",
  "severity",
  "message",
  "fix",
  "cwe",
  "effort",
  "unless",
  "also",
  "exclude",
  "per_file",
  "skip_tests",
  "justified_by",
  "explain",
  "bad",
  "good",
]

fn category(s: str): model.Category! = match s.lower() {
  "security" => model.Security
  "quality" => model.Quality
  "smell" | "code smell" => model.Smell
  "debt" | "tech debt" => model.Debt
  _ => fail("category must be security, quality, smell or debt (got `{s}`)")
}

fn rule(m: {str: Value}): rules.Rule! {
  check_keys(m, RULE_KEYS, "[[rule]]")?
  let id = get_str(m, "id", "")?
  if id == "" { return fail("[[rule]] needs an `id`") }
  let pattern = get_str(m, "pattern", "")?
  if pattern == "" { return fail("rule `{id}` needs a `pattern`") }
  match regex.regex(pattern) {
    ok(_) => {}
    err(e) => return fail("rule `{id}`: pattern: {e.message()}")
  }
  let exclude = get_str(m, "exclude", "")?
  if exclude != "" {
    match regex.regex(exclude) {
      ok(_) => {}
      err(e) => return fail("rule `{id}`: exclude: {e.message()}")
    }
  }
  let mode = get_str(m, "match", "code")?
  if !["code", "raw", "lower"].contains(mode) {
    return fail("rule `{id}`: `match` must be code, raw or lower")
  }
  let sev_name = get_str(m, "severity", "medium")?
  let sev = model.sev_of(sev_name) else {
    return fail("rule `{id}`: severity must be info, low, medium, high or critical")
  }
  let langs = get_strs(m, "languages")?
  let message = get_str(m, "message", "")?
  if message == "" { return fail("rule `{id}` needs a `message`") }
  let fix = get_str(m, "fix", "")?
  rules.Rule {
    id,
    langs: if langs.len() == 0 { ["code"] } else { langs },
    needle: get_str(m, "needle", "")?,
    pattern,
    category: category(get_str(m, "category", "smell")?)?,
    sev,
    effort: get_int(m, "effort", 10)?,
    message: if fix == "" { message } else { "{message}; {fix}" },
    raw: mode != "code",
    lower: mode == "lower",
    unless: get_strs(m, "unless")?,
    also: get_strs(m, "also")?,
    not_pattern: exclude,
    per_file: get_bool(m, "per_file", false)?,
    skip_tests: get_bool(m, "skip_tests", false)?,
    code_line: false,
    justified: get_str(m, "justified_by", "")?,
    cwe: get_str(m, "cwe", "")?,
    doc: get_str(m, "explain", "")?,
    bad: get_str(m, "bad", "")?,
    good: get_str(m, "good", "")?,
  }
}

// ---- Files ----

/// One extension file's contents.
fn parse_file(text: str, file: str): (model.LangSpec?, [rules.Rule], [str])! {
  let doc = toml.parse(text) else e => { return fail(toml.message(e)) }
  let top = match doc {
    Value.Map(m) => m
    _ => return fail("not a TOML table")
  }
  check_keys(top, ["language", "rule", "disable"], "the file")?
  let lang = match top.get("language") {
    none => none
    some(Value.Map(m)) => some(language(m, file)?)
    some(_) => return fail("`language` must be a [language] table")
  }
  var rs: [rules.Rule] = []
  match top.get("rule") {
    none => {}
    some(Value.List(xs)) => {
      for x in xs {
        match x {
          Value.Map(m) => rs.push(rule(m)?)
          _ => return fail("each [[rule]] must be a table")
        }
      }
    }
    some(_) => return fail("rules are written as [[rule]] tables")
  }
  (lang, rs, get_strs(top, "disable")?)
}

fn toml_files(dir: str): [str] uses fs {
  if !fs.is_dir(dir) { return [] }
  let names = fs.list(dir) else []
  names.filter(n => n.ends_with(".toml")).map(
    n => if dir.ends_with("/") { dir + n } else { "{dir}/{n}" },
  )
}

/// The extension files to load, in order (see the top of this file).
pub fn discover(root_abs: str, extra: [str], defaults: bool): [str] uses fs, env {
  var out: [str] = []
  if defaults {
    let config = env.get("XDG_CONFIG_HOME") else (env.get("HOME") else "") + "/.config"
    if config != "/.config" { out = out + toml_files("{config}/sift/extensions") }
    if fs.is_dir(root_abs) { out = out + toml_files("{root_abs}/.sift/extensions") }
  }
  for p in extra {
    if fs.is_dir(p) { out = out + toml_files(p) } else { out.push(p) }
  }
  out.unique()
}

/// Loads every file; a bad file is reported and skipped, never fatal.
/// Adds one extension's text to the registry; `name` labels it in errors and listings.
fn add(r: Registry, text: str, name: str, file: bool): Registry {
  var out = r
  match parse_file(text, name) {
    err(e) => out.errors.push("{name}: {e}")
    ok((lang, rs, off)) => {
      if file { out.files.push(name) } else { out.bundled.push(name) }
      match lang {
        some(l) => {
          out.langs = out.langs.filter(x => x.name.lower() != l.name.lower())
          out.langs.push(l)
        }
        none => {}
      }
      for x in rs {
        out.rules = out.rules.filter(y => y.id != x.id)
        out.rules.push(x)
        out.rules_from[x.id] = name
      }
      out.disabled = out.disabled + off
    }
  }
  out
}

/// The built-in extensions, then each file; a later language or rule replaces an earlier one
/// with its name or id, so your files override the built-ins. A bad file is reported and
/// skipped, never fatal.
/// Just the built-in extensions.
pub fn builtin(): Registry {
  var r = EMPTY
  for (name, text) in bundled.FILES { r = add(r, text, "built in: {name}", false) }
  r
}

pub fn load(paths: [str]): Registry uses fs {
  var r = builtin()
  for p in paths {
    let text = fs.read(p) else {
      r.errors.push("{p}: can't read it")
      continue
    }
    r = add(r, text, p, true)
  }
  r
}

/// Built-in rules plus extension rules: an extension rule replaces a built-in with its id,
/// and disabled ids are dropped.
pub fn all_rules(r: Registry): [rules.Rule] {
  let mine = r.rules.map(x => x.id)
  (rules.all().filter(x => !mine.contains(x.id)) + r.rules).filter(x => !r.disabled.contains(x.id))
}

/// CWE ids declared by extension rules.
pub fn cwes(r: Registry): {str: str} {
  var m: {str: str} = {}
  for x in r.rules {
    if x.cwe != "" { m[x.id] = x.cwe }
  }
  m
}

test "a language and a rule load from TOML" {
  let text = r"""
disable = ["js-console"]

[language]
name = "Go"
extensions = [".go"]
line_comment = "//"
block_comment = ["/*", "*/"]
strings = ['"', "`"]
multiline_strings = ["`"]
raw_strings = ["`"]
decisions = ["if", "for", "case", "&&", "||"]

[language.functions]
pattern = '^func\s+(\([^)]*\)\s*)?(\w+)'
name_group = 2

[[rule]]
id = "go-panic"
languages = ["go"]
pattern = 'panic\('
category = "smell"
severity = "low"
message = "panic in library code"
fix = "return an error"
"""
  let (lang, rs, off) = parse_file(text, "go.toml")?
  let l = lang else { return fail("no language") }
  assert l.name == "Go"
  assert l.block_close == "*/"
  assert l.fn_group == 2
  assert rs.len() == 1
  assert rs[0].message == "panic in library code; return an error"
  assert off == ["js-console"]
}

test "bad files explain themselves" {
  let bad = parse_file("[[rule]]\nid = \"x\"\npattern = \"(\"\nmessage = \"m\"", "x.toml")
  assert bad is err(_)
  let typo = parse_file("[language]\nname = \"Go\"\nextentions = [\".go\"]", "x.toml")
  match typo {
    err(e) => assert "{e}".contains("unknown key `extentions`")
    ok(_) => fail("should have failed")
  }
}
