/// Sift: one pass over a codebase for code quality, code smells, tech debt and security
/// vulnerabilities (including committed secrets). Reads Python, JavaScript, TypeScript, Rust
/// and Auk, plus config files for secrets.

let USAGE = """
usage: sift [path] [options]
       sift init <ci|hook|config> [path] [--force]
       sift explain <rule> [path]
       sift --version

Scans a file or directory (default: .) and reports code quality, code smells,
tech debt and security issues, with scores, grades and a fix-time estimate.
Settings can live in .sift.toml (sift init config); flags override them.

output:
  --html <file>            also write an HTML dashboard
  --json <file>            also write a JSON report ("-" for stdout, no text report)
  --sarif <file>           also write SARIF 2.1.0 (GitHub code scanning, editors)
  --markdown <file>        also write a Markdown summary for pull request comments and CI job
                           summaries ("-" for stdout; $GITHUB_STEP_SUMMARY is appended to)
  --agent                  JSON on stdout for AI agents and scripts: compact, most severe
                           first, low and above, at most 100 findings, 3 lines of context
  --limit <n>              most findings to list or export (0: all)
  --all                    list every finding (default: the top 40)
  --min <severity>         only list findings at or above: info low medium high critical
  --context <n>            lines of code around each finding in JSON (default 2; agent 3)
  --quiet                  print only the summary, no findings
  --brief                  one line of totals instead of the scorecard (for hooks and CI logs)
  --show-secrets           don't mask secret values in JSON and HTML output

only new findings:
  --since <ref>            only findings on lines changed since this git branch or commit
                           (its merge base with HEAD), including uncommitted work
  --staged                 only findings on lines in the staged changes (pre-commit hooks)
  --baseline <file>        hide the findings recorded in a baseline file
  --save-baseline <file>   record every current finding as known, then report as usual
  --no-baseline            ignore the baseline set in .sift.toml
  --author <name>          only findings on lines last changed by this contributor (name or
                           email, any part, any case)

git:
  --no-blame               don't look up who last changed each flagged line
  --no-git                 no blame, change hotspots or anything else from git
  --scan-history           also look for secrets in git history (lines added by past commits)
  --history-commits <n>    how many commits --scan-history reads (default 1000)
  --record                 add this run's scores to .sift/history.jsonl (the trend)

tests and coverage:
  --coverage <file>        read a coverage report: LCOV, Cobertura XML, Go cover profile or
                           JaCoCo XML; repeatable (default: look for coverage/lcov.info,
                           coverage.xml, coverage.out, jacoco.xml and the like)
  --no-coverage            don't read any coverage report
  --min-coverage <pct>     exit with 1 if line coverage is below this percentage

speed:
  --no-cache               analyze every file again instead of reusing unchanged files'
                           results from .sift/cache (also: cache = false in .sift.toml)
  -j, --jobs <n>           analyze files in this many parallel tasks (default: one per CPU)

rules and limits:
  --config <file>          read settings from this file instead of the nearest .sift.toml
  --no-config              ignore .sift.toml
  --ext <file|folder>      load an extension (.toml) or a folder of them; repeatable
  --no-ext                 skip ~/.config/sift/extensions and <path>/.sift/extensions
                           (the built-in extensions still load)
  --list                   show languages, rules and loaded extensions, then exit
  --fail-on <severity>     exit with 1 if any reported finding is at or above this (for CI)
  --max-complexity <n>     cyclomatic complexity limit per function (default 10)
  --max-function-lines <n> function length limit (default 50)
  --max-params <n>         parameter limit (default 5)
  --max-file-lines <n>     file length limit (default 500)
  -h, --help               show this help
  -V, --version            print the version

Suppress findings with a `sift:ignore` comment on their line, `sift:ignore-next-line`
on the line before, or `sift:ignore-file` anywhere in the file. Name the rules and say why:
  # sift:ignore py-eval, py-exec -- input is a constant from settings.py
A comment that hides nothing is reported. `sift explain <rule>` describes a rule.
"""

struct Opts {
  root: str,
  html: str,
  json_out: str,
  sarif: str,
  markdown: str,
  limit: int,
  min_sev: model.Sev,
  fail_on: model.Sev?,
  limits: checks.Limits,
  agent: bool,
  context: int,  // -1: the default for the output
  limit_set: bool,
  min_set: bool,
  show_secrets: bool,
  exts: [str],
  no_ext: bool,
  list: bool,
  no_blame: bool,
  no_git: bool,
  author: str,
  brief: bool,
  config_file: str,
  no_config: bool,
  baseline: str,
  baseline_flag: bool,  // given on the command line (so a missing file is an error)
  save_baseline: str,
  since: str,
  staged: bool,
  record: bool,
  scan_history: bool,
  history_commits: int,
  churn_months: int,
  cache: bool,
  coverage: [str],
  no_coverage: bool,
  jobs: int,
  min_coverage: float,
}

fn int_arg(args: [str], i: int, flag: str): int! {
  let v = args.get(i) else { return fail("{flag} needs a number") }
  int.parse(v) else fail("{flag} needs a number, got `{v}`")
}

fn sev_arg(args: [str], i: int, flag: str): model.Sev! {
  let v = args.get(i) else { return fail("{flag} needs a severity") }
  model.sev_of(v) else fail("{flag}: unknown severity `{v}` (info, low, medium, high, critical)")
}

fn str_arg(args: [str], i: int, what: str): str! = args.get(i) else fail(what)

/// Parses the command line on top of the project's settings.
fn parse(args: [str], cfg: config.Config): Opts! {
  var o = Opts {
    root: ".",
    html: "",
    json_out: "",
    sarif: "",
    markdown: "",
    limit: 40,
    min_sev: cfg.min else model.Info,
    fail_on: cfg.fail_on,
    limits: cfg.limits,
    agent: false,
    context: -1,
    limit_set: false,
    min_set: cfg.min is some(_),
    show_secrets: false,
    exts: [],
    no_ext: false,
    list: false,
    no_blame: !cfg.blame,
    no_git: false,
    author: "",
    brief: false,
    config_file: "",
    no_config: false,
    baseline: cfg.baseline,
    baseline_flag: false,
    save_baseline: "",
    since: cfg.since,
    staged: false,
    record: cfg.history,
    scan_history: false,
    history_commits: 1000,
    churn_months: cfg.churn_months,
    cache: cfg.cache,
    coverage: [],
    no_coverage: false,
    jobs: 0,
    min_coverage: cfg.min_coverage,
  }
  var i = 1
  var root_set = false
  while i < args.len() {
    let a = args[i]
    match a {
      "--html" => {
        o.html = str_arg(args, i + 1, "--html needs a file name")?
        i += 1
      }
      "--json" => {
        o.json_out = str_arg(args, i + 1, "--json needs a file name")?
        i += 1
      }
      "--sarif" => {
        o.sarif = str_arg(args, i + 1, "--sarif needs a file name")?
        i += 1
      }
      "--markdown" => {
        o.markdown = str_arg(args, i + 1, "--markdown needs a file name")?
        i += 1
      }
      "--all" => {
        o.limit = 0
        o.limit_set = true
      }
      "--agent" => o.agent = true
      "--show-secrets" => o.show_secrets = true
      "--no-ext" => o.no_ext = true
      "--list" => o.list = true
      "--no-blame" => o.no_blame = true
      "--no-git" => o.no_git = true
      "--brief" => o.brief = true
      "--staged" => o.staged = true
      "--record" => o.record = true
      "--scan-history" => o.scan_history = true
      "--no-config" => o.no_config = true
      "--no-cache" => o.cache = false
      "--no-coverage" => o.no_coverage = true
      "--jobs" | "-j" => {
        o.jobs = int_arg(args, i + 1, "--jobs needs a number")?
        i += 1
      }
      "--coverage" => {
        o.coverage.push(str_arg(args, i + 1, "--coverage needs a file name")?)
        i += 1
      }
      "--min-coverage" => {
        let v = str_arg(args, i + 1, "--min-coverage needs a percentage")?
        o.min_coverage = float.parse(v.strip_suffix("%") else v) else {
          return fail("--min-coverage needs a percentage, got `{v}`")
        }
        i += 1
      }
      "--no-baseline" => o.baseline = ""
      "--history-commits" => {
        o.history_commits = int_arg(args, i + 1, a)?
        i += 1
      }
      "--config" => {
        o.config_file = str_arg(args, i + 1, "--config needs a file name")?
        i += 1
      }
      "--baseline" => {
        o.baseline = str_arg(args, i + 1, "--baseline needs a file name")?
        o.baseline_flag = true
        i += 1
      }
      "--save-baseline" => {
        o.save_baseline = str_arg(args, i + 1, "--save-baseline needs a file name")?
        i += 1
      }
      "--since" => {
        o.since = str_arg(args, i + 1, "--since needs a git branch or commit")?
        i += 1
      }
      "--author" => {
        o.author = str_arg(args, i + 1, "--author needs a name or email")?
        i += 1
      }
      "--ext" => {
        o.exts.push(str_arg(args, i + 1, "--ext needs a file or folder")?)
        i += 1
      }
      "--limit" => {
        o.limit = int_arg(args, i + 1, a)?
        o.limit_set = true
        i += 1
      }
      "--context" => {
        o.context = int_arg(args, i + 1, a)?
        i += 1
      }
      "--quiet" | "-q" => o.limit = -1
      "--min" => {
        o.min_sev = sev_arg(args, i + 1, a)?
        o.min_set = true
        i += 1
      }
      "--fail-on" => {
        o.fail_on = some(sev_arg(args, i + 1, a)?)
        i += 1
      }
      "--max-complexity" => {
        o.limits = checks.Limits { complexity: int_arg(args, i + 1, a)?, ..o.limits }
        i += 1
      }
      "--max-function-lines" => {
        o.limits = checks.Limits { func_lines: int_arg(args, i + 1, a)?, ..o.limits }
        i += 1
      }
      "--max-params" => {
        o.limits = checks.Limits { params: int_arg(args, i + 1, a)?, ..o.limits }
        i += 1
      }
      "--max-file-lines" => {
        o.limits = checks.Limits { file_lines: int_arg(args, i + 1, a)?, ..o.limits }
        i += 1
      }
      _ => {
        if a.starts_with("-") { return fail("unknown option `{a}` (try --help)") }
        if root_set { return fail("only one path, please (got `{o.root}` and `{a}`)") }
        o.root = a
        root_set = true
      }
    }
    i += 1
  }
  if o.no_git { o.no_blame = true }
  o
}

fn display(path: str): str = scan.display(path)
fn absolute(path: str): str uses env, proc = scan.absolute(path)
fn project_name(abs: str): str = scan.project_name(abs)

/// `--list`: what Sift knows, built in and from extensions.
fn listing(reg: ext.Registry): str {
  var o: [str] = []
  o.push("Languages")
  o.push("  built in: Python, JavaScript, TypeScript, Rust, Auk, Config (secrets only)")
  o.push("  built-in extensions: {reg.bundled.map(b => b.strip_prefix("built in: ") else b).join(", ")}")
  for l in reg.langs {
    o.push("  {l.name}: {l.extensions.join(" ")}  ({l.source})")
  }
  let all = ext.all_rules(reg)
  let mine = reg.rules.map(x => x.id)
  o.push("")
  o.push("Rules: {all.len()} active ({reg.rules.len()} from extensions, {reg.disabled.len()} disabled)")
  for x in all {
    let tag = if mine.contains(x.id) { "  [extension]" } else { "" }
    o.push("  {x.id:<24} {x.sev.name():<8} {x.category.key():<8} {x.langs.join(",")}{tag}")
  }
  if reg.disabled.len() > 0 { o.push("  disabled: {reg.disabled.join(", ")}") }
  o.push("")
  o.push("Extension files")
  if reg.files.len() == 0 {
    o.push("  none of your own (looked in ~/.config/sift/extensions and <path>/.sift/extensions)")
  }
  for f in reg.files { o.push("  {f}") }
  o.join("\n")
}

/// Settings for this scan: --config, else the nearest .sift.toml, unless --no-config.
fn settings(pre: Opts, abs: str): config.Config! uses fs {
  if pre.no_config { return config.DEFAULT }
  if pre.config_file != "" { return config.load(pre.config_file) }
  match config.find(abs) {
    some(p) => config.load(p)
    none => config.DEFAULT
  }
}

fn inside(path: str, base: str): str? = scan.inside(path, base)

/// `sift explain <rule> [path]`: a rule's documentation. The path (default .) decides which
/// project extensions are loaded, so a project's own rules can be explained too.
fn explain_cmd(args: [str]): int! uses fs, env, proc {
  let id = args.get(2) else { return fail("usage: sift explain <rule> [path]  (sift --list shows every rule)") }
  let root = args.get(3) else "."
  let reg = ext.load(ext.discover(absolute(root), [], true))
  match explain.lookup(id, reg) {
    some(i) => {
      term.println(explain.text(i))
      0
    }
    none => {
      let near = explain.similar(id, reg)
      let hint = if near.len() > 0 { "; did you mean {near.join(", ")}?" } else { " (sift --list shows every rule)" }
      fail("no rule `{id}`{hint}")
    }
  }
}

/// The branch a CI job checked out (its checkout is a detached HEAD): GitHub pull requests,
/// GitHub pushes, GitLab. "" elsewhere.
fn ci_branch(): str uses env {
  for k in ["GITHUB_HEAD_REF", "GITHUB_REF_NAME", "CI_COMMIT_REF_NAME"] {
    let v = env.get(k) else ""
    if v != "" { return v }
  }
  ""
}

fn main(args: [str]): int! uses fs, env, proc, time {
  if args.contains("-h") || args.contains("--help") {
    print(USAGE)
    return 0
  }
  if args.contains("--version") || args.contains("-V") || args.get(1) == some("version") {
    print("sift {report.VERSION}")
    return 0
  }
  if args.get(1) == some("init") { return init.run(args[2..args.len()], p => absolute(p)) }
  if args.get(1) == some("explain") { return explain_cmd(args) }

  // The command line once to find the project, then again on top of its settings.
  let pre = parse(args, config.DEFAULT)?
  if !fs.exists(pre.root) { return fail("no such file or directory: {pre.root}") }
  let abs = absolute(pre.root)
  let cfg = settings(pre, abs)?
  let o = parse(args, cfg)?
  let is_dir = fs.is_dir(abs)

  let reg = ext.load(ext.discover(abs, o.exts, !o.no_ext))
  for e in reg.errors { eprint("sift: extension skipped: {e}") }
  if o.list {
    print(listing(reg))
    return 0
  }

  let st = scan.Settings {
    limits: o.limits,
    ignore: cfg.ignore,
    disable: cfg.disable,
    severity: cfg.severity,
    require_reason: cfg.require_reason,
    cache: o.cache && is_dir,
    jobs: o.jobs,
    coverage: if o.no_coverage {
      []
    } else if o.coverage.len() > 0 {
      coverage.load(o.coverage)?
    } else if cfg.coverage.len() > 0 {
      coverage.load(cfg.coverage)?
    } else if is_dir {
      // Reports found in the usual places: a broken one is skipped, not fatal.
      coverage.discover(o.root).map(p => coverage.load([display(p)]) else []).flat_map(d => d)
    } else {
      []
    },
  }
  let cache_key = if st.cache { cache.key(reg, o.limits) } else { "" }
  let prev = if st.cache { cache.load(abs, cache_key) } else { {} }
  let an = scan.analyze(o.root, abs, reg, st, prev)
  if st.cache { cache.save(abs, cache_key, an.cache) }
  let srcs = an.srcs
  var findings = an.findings
  let nfuncs = an.nfuncs
  let funcs_per_file = an.funcs_per_file
  let complexity = an.complexity
  let compiled = an.compiled
  let off = reg.disabled + cfg.disable
  if srcs.len() == 0 { eprint("sift: no files Sift can read under {o.root}") }

  // ---- git ----
  let top = if o.no_git { none } else { blame.repo_root(abs) }
  // Each file's path from the repository's top, and the scanned folder's.
  var repo_path: {str: str} = {}
  var rel_root = ""
  match top {
    some(t) => {
      for s in srcs { repo_path[s.path] = inside(absolute(s.path), t) else s.path }
      rel_root = inside(
        if is_dir { abs } else { abs.split("/").take(abs.split("/").len() - 1).join("/") },
        t,
      ) else ""
    }
    none => {}
  }
  var history_blames: {str: blame.Blame} = {}
  if o.scan_history {
    match top {
      some(t) => {
        let present = findings.filter(f => f.rule.starts_with("secret-")).map(f => f.snippet.trim())
        let past = secrets.history(t, rel_root, o.history_commits, compiled, reg.langs, present)
        // Shown like the scanned files: relative to the path given on the command line.
        let shown_as = (p: str) => {
          let r = if rel_root == "" { p } else { p.strip_prefix(rel_root + "/") else p }
          if o.root == "." || !is_dir {
            r
          } else {
            display((o.root.strip_suffix("/") else o.root) + "/" + r)
          }
        }
        for f in past.findings.filter(f => !off.contains(f.rule)) {
          let g = model.Finding { file: shown_as(f.file), ..f }
          findings.push(g)
          match past.blames.get("{f.file}:{f.line}") {
            some(b) => history_blames["{g.file}:{g.line}"] = b
            none => {}
          }
        }
        eprint("sift: read {past.commits} commits of history; {past.findings.len()} secret(s) no longer in the code")
      }
      none => return fail("--scan-history needs a git repository")
    }
  }

  let now = time.now()
  var summary = score.Summary {
    tests: an.tests,
    scan: match top {
      // A CI checkout is detached: its branch comes from the environment.
      some(t) => vcs.head(t, blame.iso(now / 1000), ci_branch())
      none => model.ScanInfo { time: blame.iso(now / 1000), ..model.NO_SCAN }
    },
    ..score.summarize(project_name(abs), abs, srcs, findings, nfuncs),
  }
  match top {
    some(t) => if o.churn_months > 0 {
      let c = vcs.churn(t, rel_root, o.churn_months)
      var commits: {str: int} = {}
      var authors: {str: int} = {}
      for s in srcs {
        let rp = repo_path.get(s.path) else s.path
        commits[s.path] = c.commits.get(rp) else 0
        authors[s.path] = c.authors.get(rp) else 0
      }
      summary = score.Summary {
        churn: score.churn_spots(srcs, findings, commits, authors, complexity),
        churn_months: o.churn_months,
        ..summary,
      }
    }
    none => {}
  }

  // Paths from the scanned folder (the file's own name when scanning one file).
  var root_rel: {str: str} = {}
  for s in srcs {
    let r = inside(absolute(s.path), abs) else s.path
    root_rel[s.path] = if r == "" { s.path.split("/").last() else s.path } else { r }
  }
  let id_of = export.ids(findings, root_rel)
  let today = blame.date(time.now() / 1000)
  if o.save_baseline != "" {
    let parts = o.save_baseline.split("/")
    if parts.len() > 1 { init.mkdirs(parts.take(parts.len() - 1).join("/"))? }
    let entries = findings.map(
      f => (id_of.get(export.key(f)) else "", root_rel.get(f.file) else f.file),
    )
    fs.write(o.save_baseline, baseline.render(entries, today))?
    eprint("sift: saved {findings.len()} findings as known in {o.save_baseline}")
  }

  // ---- what to report: new since a baseline or a branch, by an author ----
  var out = findings
  var scope: [str] = []
  if o.baseline != "" && o.save_baseline == "" {
    if fs.exists(o.baseline) {
      let known = baseline.parse(fs.read(o.baseline)?) else e => {
        return fail("{o.baseline}: {e}")
      }
      let now = id_of.values()
      out = out.filter(f => !known.ids.contains(id_of.get(export.key(f)) else ""))
      // Gone from the scan, and not because the settings now skip its file.
      let fixed = known.ids.filter(
        k => !now.contains(k) && !glob.any(cfg.ignore, known.files.get(k) else ""),
      ).len()
      scope.push("new since the baseline ({findings.len() - out.len()} known hidden, {fixed} fixed)")
    } else if o.baseline_flag {
      return fail("no baseline at {o.baseline}; create it with --save-baseline {o.baseline}")
    } else {
      eprint("sift: no baseline at {o.baseline} yet; create it with --save-baseline {o.baseline}")
    }
  }
  if o.since != "" || o.staged {
    let t = top else { return fail("--since and --staged need a git repository") }
    let ch = if o.staged { vcs.staged(t)? } else { vcs.changes_since(t, o.since)? }
    out = out.filter(f => match repo_path.get(f.file) {
      some(rp) =>
        ch.new_files.contains(rp) || (f.line > 0 && (ch.lines.get(rp) else []).contains(f.line))
      none => false
    })
    scope.push(if o.staged { "in the staged changes" } else { "on lines changed since {o.since}" })
    // Coverage of the changed lines (all of a new file's).
    if an.covered.len() > 0 {
      var changed: {str: [int]} = {}
      for s in srcs {
        let rp = repo_path.get(s.path) else { continue }
        if ch.new_files.contains(rp) {
          changed[s.path] = (an.covered.get(s.path) else {}).keys()
        } else {
          match ch.lines.get(rp) {
            some(ls) => changed[s.path] = ls
            none => {}
          }
        }
      }
      let (n, c) = coverage.diff(an.covered, changed)
      summary = score.Summary { tests: coverage.with_diff(summary.tests, n, c), ..summary }
    }
  }

  // git blame for the findings that will actually be shown or exported.
  let agent_limit = if o.limit_set { o.limit } else { 100 }
  let agent_min = if o.min_set { o.min_sev } else { model.Low }
  let shown = report.ordered(out)
  let targets = if o.author != "" || o.sarif != "" {
    shown
  } else if o.agent {
    let xs = shown.filter(f => f.sev.rank() >= agent_min.rank())
    if agent_limit > 0 { xs.take(agent_limit) } else { xs }
  } else if o.json_out != "" || o.html != "" || o.limit == 0 {
    shown
  } else if o.limit > 0 {
    shown.filter(f => f.sev.rank() >= o.min_sev.rank()).take(o.limit)
  } else {
    []
  }
  var blames: {str: blame.Blame} = {}
  match top {
    some(t) => if !o.no_blame && targets.len() > 0 {
      var files: {str: str} = {}
      for s in srcs { files[absolute(s.path)] = s.path }
      let (b, skipped) = blame.collect(t, files, targets.map(f => (f.file, f.line)), 500)
      blames = b
      if skipped > 0 { eprint("sift: blame skipped for {skipped} more file(s) (limit 500)") }
    }
    none => {}
  }
  for k, b in history_blames { blames[k] = b }

  if o.author != "" {
    if o.no_blame { return fail("--author needs blame; drop --no-blame and --no-git") }
    if blames.len() == 0 { return fail("--author needs a git repository with committed history") }
    out = out.filter(f => match blames.get("{f.file}:{f.line}") {
      some(b) => b.by(o.author)
      none => false
    })
    let names = out.map(f => blames.get("{f.file}:{f.line}")?.author else "").unique()
    scope.push("by {o.author}" + if names.len() > 0 { " ({names.join(", ")})" } else { "" })
  }
  let repo_url = match top {
    some(t) => blame.web_url(t)
    none => ""
  }

  // ---- trend ----
  var trend: [history.Entry] = []
  if is_dir {
    if o.record {
      trend = history.record(abs, history.entry(summary, now, summary.scan.short_commit))?
    } else {
      trend = history.read(abs)
    }
  }

  let scope_text = scope.join(" · ")
  let full = export.Options {
    context: 0,
    limit: 0,
    min_sev: model.Info,
    compact: false,
    redact: !o.show_secrets,
    all_files: true,
  }
  let to_file = export.Options {
    context: if o.context >= 0 { o.context } else { 2 },
    limit: if o.limit_set { o.limit } else { 0 },
    min_sev: o.min_sev,
    compact: false,
    redact: !o.show_secrets,
    all_files: true,
  }
  let input = export.Input {
    summary,
    findings: out,
    srcs,
    funcs_per_file,
    cwes: ext.cwes(reg),
    ext_files: reg.files,
    blames,
    repo_url,
    ids: id_of,
    scope: scope_text,
    history: trend,
    suppressions: an.suppressions,
    docs: explain.docs_for(out, reg),
  }
  let render = (opts: export.Options) => export.render(input, opts)
  let extra = report.Extra { scope: scope_text, trend, brief: o.brief }
  let md_text = if o.markdown == "" {
    ""
  } else {
    mdreport.render(mdreport.Input {
      summary,
      findings: out,
      ids: id_of,
      scope: scope_text,
      trend,
      repo_url,
      sha: match top {
        some(_) => env.get("GITHUB_SHA") else summary.scan.commit
        none => ""
      },
      paths: repo_path,
      docs: input.docs,
      limit: if o.limit_set && o.limit > 0 { o.limit } else { 50 },
      fail_on: o.fail_on,
    })
  }

  if o.agent {
    print(
      render(export.Options {
        context: if o.context >= 0 { o.context } else { 3 },
        limit: agent_limit,
        min_sev: agent_min,
        compact: true,
        redact: !o.show_secrets,
        all_files: false,
      }),
    )
  } else if o.json_out == "-" {
    print(render(to_file))
  } else if o.markdown == "-" {
    print(md_text)
  } else {
    if o.limit >= 0 {
      term.println(report.text(summary, out, o.limit, o.min_sev, blames, extra))
    } else {
      term.println(report.text(summary, [], 0, model.Critical, blames, extra))
    }
    if o.json_out != "" {
      fs.write(o.json_out, render(to_file))?
      term.println(term.gray("JSON report: {o.json_out}"))
    }
  }
  let quiet_files = o.json_out == "-" || o.markdown == "-" || o.agent || o.brief
  if o.markdown != "" && o.markdown != "-" {
    // A job summary file is shared by every step: add to it.
    if env.get("GITHUB_STEP_SUMMARY") == some(o.markdown) && fs.exists(o.markdown) {
      fs.append(o.markdown, md_text)?
    } else {
      fs.write(o.markdown, md_text)?
    }
    if !quiet_files { term.println(term.gray("Markdown: {o.markdown}")) }
  }
  if o.html != "" {
    fs.write(o.html, htmlreport.render(render(full)))?
    if !quiet_files { term.println(term.gray("HTML dashboard: {o.html}")) }
  }
  if o.sarif != "" {
    let paths = if top is some(_) { repo_path } else { {} }
    var help: {str: str} = {}
    for k, d in input.docs { help[k] = d.help }
    fs.write(
      o.sarif,
      sarif.render(sarif.Input {
        findings: out,
        ids: id_of,
        cwes: ext.cwes(reg),
        paths,
        blames,
        help,
        scan: summary.scan,
        repo_url,
      }),
    )?
    if !quiet_files { term.println(term.gray("SARIF: {o.sarif}")) }
  }
  if cfg.file != "" && !quiet_files { term.println(term.gray("Settings: {cfg.file}")) }

  let failing = match o.fail_on {
    some(t) => out.filter(f => f.sev.rank() >= t.rank()).len()
    none => 0
  }
  // --min-coverage: the changed lines' coverage with --since/--staged, else the whole project's.
  var low_coverage = false
  if o.min_coverage > 0.0 {
    match summary.tests.coverage {
      some(cs) => {
        let (what, p) = if cs.diff_lines > 0 { ("changed lines", cs.diff_percent) } else { ("lines", cs.percent) }
        if p < o.min_coverage {
          eprint("sift: coverage of {what} is {p}%, below --min-coverage {o.min_coverage}%")
          low_coverage = true
        }
      }
      none => {
        eprint("sift: --min-coverage needs a coverage report (see --coverage)")
        low_coverage = true
      }
    }
  }
  if failing > 0 {
    eprint("sift: {failing} finding(s) at or above --fail-on threshold")
  }
  if failing > 0 || low_coverage { 1 } else { 0 }
}
