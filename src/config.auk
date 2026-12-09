/// The project's settings: `.sift.toml` in the scanned folder or, inside a git repository,
/// in any folder up to the repository's top (the nearest wins). Command-line flags override
/// it. `sift init config` writes a commented starting point.

/// Settings for some paths only: `[[override]]` tables, applied in order (later ones win).
pub struct Override {
  paths: [str],                // path patterns from the config's folder (glob.auk)
  limits: {str: int},          // [limits] keys to change, e.g. "function_lines"
  disable: [str],              // rule ids switched off in these paths
  enable: [str],               // rule ids switched back on in these paths
  severity: {str: model.Sev},
}

pub struct Config {
  file: str,                   // where it was read; "" when there is none
  overrides: [Override],
  ignore: [str],               // path patterns to skip (glob.auk)
  disable: [str],              // rule ids switched off
  severity: {str: model.Sev},  // rule id -> severity to use instead
  limits: checks.Limits,
  min: model.Sev?,
  fail_on: model.Sev?,
  baseline: str,  // a baseline file, relative to the config file
  since: str,     // a git ref: only report changes since it
  history: bool,  // record every run's scores in .sift/history.jsonl
  blame: bool,
  churn_months: int,  // how far back change hotspots look (0: off)
  require_reason: bool,  // suppression comments must say why after `--`
  cache: bool,           // reuse unchanged files' results from .sift/cache
  coverage: [str],       // coverage reports, relative to the config file ([]: look in the usual places)
  min_coverage: float,   // fail when line coverage is below this percentage (0: off)
  mutation: [str],       // mutation testing reports, relative to the config file ([]: the usual places)
}

pub let DEFAULT = Config {
  file: "",
  overrides: [],
  ignore: [],
  disable: [],
  severity: {},
  limits: checks.DEFAULT_LIMITS,
  min: none,
  fail_on: none,
  baseline: "",
  since: "",
  history: false,
  blame: true,
  churn_months: 12,
  require_reason: false,
  cache: true,
  coverage: [],
  min_coverage: 0.0,
  mutation: [],
}

pub let NAME = ".sift.toml"

fn sev(m: {str: Value}, k: str): model.Sev?! {
  let s = ext.get_str(m, k, "")?
  if s == "" { return none }
  some(
    model.sev_of(
      s,
    ) else { return fail("`{k}`: unknown severity `{s}` (info, low, medium, high, critical)") },
  )
}

fn dir_of(p: str): str {
  let parts = p.split("/")
  if parts.len() <= 1 { "." } else { parts.take(parts.len() - 1).join("/") }
}

/// Parses a config file's text. `file` names it in errors and anchors relative paths.
pub fn parse(text: str, file: str): Config! {
  let doc = toml.parse(text) else e => { return fail(toml.message(e)) }
  let top = match doc {
    Value.Map(m) => m
    _ => return fail("not a TOML table")
  }
  ext.check_keys(
    top,
    [
      "ignore",
      "disable",
      "severity",
      "limits",
      "min",
      "fail_on",
      "baseline",
      "since",
      "history",
      "blame",
      "churn_months",
      "require_reason",
      "cache",
      "coverage",
      "min_coverage",
      "override",
      "mutation",
    ],
    "the file",
  )?
  let lim = ext.get_table(top, "limits")?
  ext.check_keys(lim, LIMIT_KEYS, "[limits]")?
  let d = checks.DEFAULT_LIMITS
  let limits = checks.Limits {
    complexity: ext.get_int(lim, "complexity", d.complexity)?,
    func_lines: ext.get_int(lim, "function_lines", d.func_lines)?,
    params: ext.get_int(lim, "params", d.params)?,
    depth: ext.get_int(lim, "nesting", d.depth)?,
    file_lines: ext.get_int(lim, "file_lines", d.file_lines)?,
    line_len: ext.get_int(lim, "line_length", d.line_len)?,
    dup_window: ext.get_int(lim, "duplicate_lines", d.dup_window)?,
  }
  let overrides = severities(ext.get_table(top, "severity")?, "[severity]")?
  let base = ext.get_str(top, "baseline", "")?
  Config {
    file,
    overrides: parse_overrides(top)?,
    ignore: ext.get_strs(top, "ignore")?,
    disable: ext.get_strs(top, "disable")?,
    severity: overrides,
    limits,
    min: sev(top, "min")?,
    fail_on: sev(top, "fail_on")?,
    baseline: if base == "" || base.starts_with("/") { base } else { dir_of(file) + "/" + base },
    since: ext.get_str(top, "since", "")?,
    history: ext.get_bool(top, "history", false)?,
    blame: ext.get_bool(top, "blame", true)?,
    churn_months: ext.get_int(top, "churn_months", 12)?,
    require_reason: ext.get_bool(top, "require_reason", false)?,
    cache: ext.get_bool(top, "cache", true)?,
    coverage: (ext.get_strs(top, "coverage")?).map(
      p => if p.starts_with("/") { p } else { dir_of(file) + "/" + p },
    ),
    mutation: (ext.get_strs(top, "mutation")?).map(
      p => if p.starts_with("/") { p } else { dir_of(file) + "/" + p },
    ),
    min_coverage: match top.get("min_coverage") {
      none => 0.0
      some(Value.Int(n)) => float(n)
      some(Value.Float(x)) => x
      some(_) => return fail("`min_coverage` must be a number (a percentage)")
    },
  }
}

let LIMIT_KEYS = [
  "complexity",
  "function_lines",
  "params",
  "nesting",
  "file_lines",
  "line_length",
  "duplicate_lines",
]

fn severities(t: {str: Value}, what: str): {str: model.Sev}! {
  var out: {str: model.Sev} = {}
  for k, v in t {
    match v {
      Value.Str(s) => out[k] = model.sev_of(s) else {
        return fail("{what} {k}: unknown severity `{s}`")
      }
      _ => return fail("{what} {k} must be a severity name, like \"low\"")
    }
  }
  out
}

fn parse_overrides(top: {str: Value}): [Override]! {
  let items = match top.get("override") {
    none => return []
    some(Value.List(xs)) => xs
    some(_) => return fail("`override` must be [[override]] tables")
  }
  var out: [Override] = []
  for n, v in items {
    let what = "[[override]] #{n + 1}"
    let m = match v {
      Value.Map(m) => m
      _ => return fail("{what} must be a table")
    }
    ext.check_keys(m, ["paths", "limits", "disable", "enable", "severity"], what)?
    let paths = ext.get_strs(m, "paths")?
    if paths.len() == 0 { return fail("{what} needs `paths`, e.g. paths = [\"tests/\"]") }
    let lt = ext.get_table(m, "limits")?
    ext.check_keys(lt, LIMIT_KEYS, "{what} limits")?
    var limits: {str: int} = {}
    for k in LIMIT_KEYS {
      if lt.contains(k) { limits[k] = ext.get_int(lt, k, 0)? }
    }
    out.push(Override {
      paths,
      limits,
      disable: ext.get_strs(m, "disable")?,
      enable: ext.get_strs(m, "enable")?,
      severity: severities(ext.get_table(m, "severity")?, "{what} severity")?,
    })
  }
  out
}

/// The limits with an override's changes.
pub fn with_limits(l: checks.Limits, m: {str: int}): checks.Limits = checks.Limits {
  complexity: m.get("complexity") else l.complexity,
  func_lines: m.get("function_lines") else l.func_lines,
  params: m.get("params") else l.params,
  depth: m.get("nesting") else l.depth,
  file_lines: m.get("file_lines") else l.file_lines,
  line_len: m.get("line_length") else l.line_len,
  dup_window: m.get("duplicate_lines") else l.dup_window,
}

/// The config file for a scan of `abs` (an absolute path), if there is one.
pub fn find(abs: str): str? uses fs {
  var dir = if fs.is_dir(abs) { abs } else { dir_of(abs) }
  let top = blame.repo_root(abs) else dir
  loop {
    if fs.exists("{dir}/{NAME}") { return some("{dir}/{NAME}") }
    if dir == top || dir == "/" || dir == "" || !dir.starts_with(top) { return none }
    dir = dir_of(dir)
  }
}

pub fn load(path: str): Config! uses fs {
  let text = fs.read(path) else { return fail("{path}: can't read it") }
  parse(text, path) else e => fail("{path}: {e}")
}

/// Written by `sift init config`.
pub let TEMPLATE = r"""# Sift settings for this project. Command-line flags override these.
# Reference: README.md, "Project config".

# Paths to skip, like .gitignore: "name" anywhere, "dir/" a folder, "src/gen/**" from here.
ignore = [
  # "generated/",
  # "*.pb.go",
]

# Rules to switch off (ids are shown in [brackets] in the report; `sift --list` lists all).
disable = [
  # "too-many-params",
]

# Only list findings at or above this severity: info, low, medium, high, critical.
# min = "low"

# Exit with 1 if any finding is at or above this (for CI).
# fail_on = "high"

# Known findings to hide: create with `sift --save-baseline .sift/baseline.json`.
# baseline = ".sift/baseline.json"

# Only report findings on lines changed since this git branch or commit.
# since = "origin/main"

# Record each run's scores in .sift/history.jsonl for the trend chart.
history = false

# Look up who last changed each flagged line (git blame).
blame = true

# Months of git history for change hotspots (0: off).
churn_months = 12

# Require every sift:ignore comment to give a reason after `--`.
require_reason = false

# Different settings for some paths. Each [[override]] applies to files matching its
# `paths` (patterns like `ignore` above); later blocks win. Any of limits, disable, enable
# (switch a rule back on) and severity.
#
# [[override]]
# paths = ["tests/", "**/*_test.go"]
# disable = ["long-function"]
#
# [override.limits]
# function_lines = 150
# complexity = 20
#
# [[override]]
# paths = ["migrations/", "scripts/"]
# limits = { file_lines = 2000 }
# severity = { "py-exec" = "low" }

# Reuse unchanged files' results from .sift/cache (it keeps itself out of git).
cache = true

# Coverage reports from your test runner (LCOV, Cobertura XML, Go cover profile, JaCoCo XML).
# Without this, Sift looks for coverage/lcov.info, coverage.xml, coverage.out and the like.
# coverage = ["coverage/lcov.info"]

# Fail when line coverage is below this percentage (0: off).
# min_coverage = 80

# Mutation testing reports (Stryker JSON, PIT mutations.xml, cargo-mutants outcomes.json).
# Without this, Sift looks for reports/mutation/mutation.json and the like.
# mutation = ["reports/mutation/mutation.json"]

[limits]
complexity = 10        # cyclomatic complexity per function
function_lines = 50
params = 5
nesting = 4
file_lines = 500
line_length = 120
duplicate_lines = 6    # matching lines that count as duplicated code

# Use a different severity for a rule.
[severity]
# "rs-unwrap" = "info"
"""

test "parses a config" {
  let c = parse(r"""
ignore = ["generated/", "*.pb.go"]
disable = ["long-lines"]
fail_on = "high"
baseline = ".sift/baseline.json"
history = true
[limits]
complexity = 15
[severity]
"rs-unwrap" = "info"
""", "/p/.sift.toml")?
  assert c.ignore == ["generated/", "*.pb.go"]
  assert c.limits.complexity == 15
  assert c.limits.params == 5
  assert c.fail_on == some(model.High)
  assert c.baseline == "/p/.sift/baseline.json"
  assert c.history
  assert c.severity.get("rs-unwrap") == some(model.Info)
}

test "per-path overrides" {
  let c = parse(r"""
disable = ["long-lines"]

[limits]
function_lines = 40

[[override]]
paths = ["tests/", "*_test.go"]
disable = ["long-function"]
enable = ["long-lines"]

[override.limits]
function_lines = 200

[override.severity]
"py-eval" = "info"

[[override]]
paths = ["migrations/**"]
limits = { file_lines = 2000 }
""", "/p/.sift.toml")?
  assert c.overrides.len() == 2
  let o = c.overrides[0]
  assert o.paths == ["tests/", "*_test.go"]
  assert o.limits == {"function_lines": 200}
  assert o.disable == ["long-function"]
  assert o.enable == ["long-lines"]
  assert o.severity == {"py-eval": model.Info}
  assert c.overrides[1].limits == {"file_lines": 2000}
  let l = with_limits(c.limits, o.limits)
  assert l.func_lines == 200
  assert l.params == c.limits.params
  assert parse("[[override]]\ndisable = [\"x\"]\n", "/p/.sift.toml") is err(_)
  assert parse("[[override]]\npaths = [\"a/\"]\nlimits = " + r"{ lines = 3 }" + "\n", "/p/.sift.toml") is err(_)
}

test "the template parses" {
  let c = parse(TEMPLATE, "/p/.sift.toml")?
  assert c.limits.complexity == 10
  assert c.blame
}

test "config errors are clear" {
  match parse("colour = 1", "x") {
    ok(_) => assert false
    err(e) => assert "{e}".contains("unknown key `colour`")
  }
  match parse("[severity]\nx = \"loud\"", "x") {
    ok(_) => assert false
    err(e) => assert "{e}".contains("loud")
  }
}
