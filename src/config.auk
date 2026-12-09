/// The project's settings: `.sift.toml` in the scanned folder or, inside a git repository,
/// in any folder up to the repository's top (the nearest wins). Command-line flags override
/// it. `sift init config` writes a commented starting point.

pub struct Config {
  file: str,                   // where it was read; "" when there is none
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
}

pub let DEFAULT = Config {
  file: "",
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
    ],
    "the file",
  )?
  let lim = ext.get_table(top, "limits")?
  ext.check_keys(
    lim,
    [
      "complexity",
      "function_lines",
      "params",
      "nesting",
      "file_lines",
      "line_length",
      "duplicate_lines",
    ],
    "[limits]",
  )?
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
  var overrides: {str: model.Sev} = {}
  for k, v in ext.get_table(top, "severity")? {
    match v {
      Value.Str(s) => overrides[k] = model.sev_of(s) else {
        return fail("[severity] {k}: unknown severity `{s}`")
      }
      _ => return fail("[severity] {k} must be a severity name, like \"low\"")
    }
  }
  let base = ext.get_str(top, "baseline", "")?
  Config {
    file,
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
    min_coverage: match top.get("min_coverage") {
      none => 0.0
      some(Value.Int(n)) => float(n)
      some(Value.Float(x)) => x
      some(_) => return fail("`min_coverage` must be a number (a percentage)")
    },
  }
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

# Reuse unchanged files' results from .sift/cache (it keeps itself out of git).
cache = true

# Coverage reports from your test runner (LCOV, Cobertura XML, Go cover profile, JaCoCo XML).
# Without this, Sift looks for coverage/lcov.info, coverage.xml, coverage.out and the like.
# coverage = ["coverage/lcov.info"]

# Fail when line coverage is below this percentage (0: off).
# min_coverage = 80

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
