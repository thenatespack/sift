/// Terminal and JSON reports.

fn sev_color(s: model.Sev, text: str): str = match s {
  Critical => term.bold(term.fg(text, term.BrightRed))
  High => term.red(text)
  Medium => term.yellow(text)
  Low => term.cyan(text)
  Info => term.gray(text)
}

fn grade_color(g: str, text: str): str = match g {
  "A" => term.bold(term.green(text))
  "B" => term.green(text)
  "C" => term.yellow(text)
  "D" => term.fg(text, term.BrightRed)
  _ => term.bold(term.red(text))
}

fn thousands(n: int): str {
  let s = str(n)
  var out: [char] = []
  let cs = s.chars()
  for i in 0..cs.len() {
    if i > 0 && (cs.len() - i) % 3 == 0 { out.push(',') }
    out.push(cs[i])
  }
  str(out)
}

fn clip(s: str, n: int): str = if s.len() > n { s[0..n - 1] + "…" } else { s }

fn bar(score: int): str {
  let full = score / 5
  "█".repeat(full) + term.gray("░".repeat(20 - full))
}

/// Sorts findings most severe first, then by file and line.
pub fn ordered(fs_: [model.Finding]): [model.Finding] =
  fs_.sort_by(f => (-f.sev.rank(), f.file, f.line, f.rule))

/// What the text report shows beyond the summary and findings.
pub struct Extra {
  scope: str,              // "" or what the findings were narrowed to ("new since origin/main")
  trend: [history.Entry],  // recorded scores, oldest first
  brief: bool,             // one summary line instead of the scorecard (for hooks)
}

pub let NO_EXTRA = Extra { scope: "", trend: [], brief: false }

fn tail(xs: [int], n: int): [int] = if xs.len() <= n { xs } else { xs[xs.len() - n..xs.len()] }

fn signed(n: int): str = if n > 0 { "+{n}" } else { str(n) }

pub fn text(
  s: score.Summary,
  fs_: [model.Finding],
  limit: int,
  min_sev: model.Sev,
  blames: {str: blame.Blame},
  x: Extra,
): str {
  var o: [str] = []
  if x.brief {
    return brief(s, fs_, limit, min_sev, blames, x)
  }
  o.push("")
  o.push(
    term.bold("Sift") +
      term.gray(" · code quality, smells, tech debt & security") +
      "  " +
      term.bold(s.root) +
      " " +
      term.gray(s.path),
  )
  let langs = s.languages.entries().map((k, v) => "{k} {v}").join(", ")
  o.push(
    term.gray("{s.files} files · {thousands(s.loc)} lines of code · {s.functions} functions · {langs}"),
  )
  let at = scanned(s.scan)
  if at != "" { o.push(term.gray(at)) }
  o.push("")
  var head =
    "  " + grade_color(s.grade, " {s.grade} ") + "  " + term.bold("Overall {s.overall}/100")
  if x.trend.len() >= 2 {
    let first = x.trend[0]
    let prev = x.trend[x.trend.len() - 2]
    let last = x.trend[x.trend.len() - 1]
    let d = last.overall - prev.overall
    let since = last.overall - first.overall
    let col = (n: int, t: str) => if n > 0 {
      term.green(t)
    } else if n < 0 {
      term.red(t)
    } else {
      term.gray(t)
    }
    head = head +
      "   " +
      history.spark(tail(x.trend.map(e => e.overall), 24)) +
      "  " +
      col(d, "{signed(d)} since last run") +
      term.gray(" · {signed(since)} since {first.date} ({x.trend.len()} runs)")
  }
  o.push(head)
  o.push("")
  for c in s.cats {
    let label = term.pad_right(c.name, 11)
    let cnt = if c.count == 1 { "1 finding" } else { "{c.count} findings" }
    o.push("  {label} {grade_color(c.grade, c.grade)}  {term.pad_left(str(c.score), 3)}  {bar(c.score)}  {term.gray(cnt)}")
  }
  o.push("")
  o.push(
    "  " +
      term.bold("Tech debt") +
      "  {score.duration(s.debt_minutes)} to fix · debt ratio {s.debt_ratio * 100.0:.1}% · rating " +
      grade_color(if s.debt_rating == "E" { "F" } else { s.debt_rating }, s.debt_rating),
  )
  let sevs = model.SEVERITIES.map(
    v => sev_color(v, "{s.by_sev.get(v.name()) else 0} {v.name()}"),
  ).join(term.gray(" · "))
  o.push("  " + term.bold("Findings") + "   {sevs}")
  for l in tests_lines(s.tests) { o.push(l) }

  if s.hotspots.len() > 0 {
    o.push("")
    o.push(term.bold("Hotspots") + term.gray("  (files with the most weighted findings)"))
    for h in s.hotspots.take(5) {
      o.push("  {term.pad_left(str(h.penalty), 5)}  {h.file} {term.gray("({h.count})")}")
    }
  }

  match s.tests.coverage {
    some(cs) => if cs.files.filter(f => f.percent < 100.0).len() > 0 {
      o.push("")
      o.push(term.bold("Least covered") + term.gray("  (line coverage from {cs.sources.join(", ")})"))
      for f in cs.files.filter(f => f.percent < 100.0).take(5) {
        o.push("  {term.pad_left("{f.percent:.1}%", 6)}  {f.path} {term.gray("({f.covered}/{f.lines} lines)")}")
      }
    }
    none => {}
  }

  let risky = s.tests.risky.take(5)
  if risky.len() > 0 {
    o.push("")
    let how = if s.tests.coverage is some(_) { "complexity × share not run by tests" } else { "complexity × not named in tests" }
    let churn = if risky.any(r => r.commits > 0) { " × recent commits" } else { "" }
    o.push(term.bold("Riskiest code") + term.gray("  ({how}{churn})"))
    for r in risky {
      let cov = if r.covered >= 0.0 { "{r.covered:.0}% covered" } else if r.tested { "named in tests" } else { "no test names it" }
      let ch = if r.commits == 1 { " · 1 commit" } else if r.commits > 1 { " · {r.commits} commits" } else { "" }
      o.push("  {term.pad_left(str(r.risk), 6)}  {term.bold("{r.file}:{r.line}")} {r.name}  " + term.gray("complexity {r.complexity} · {cov}{ch}"))
    }
  }

  if s.churn.len() > 0 {
    o.push("")
    o.push(
      term.bold("Change hotspots") +
        term.gray("  (complex files changed often in the last {s.churn_months} months: where bugs come from)"),
    )
    for h in s.churn.take(5) {
      o.push(
        "  {term.pad_left(str(h.commits), 4)} commits × complexity {term.pad_right(str(h.complexity), 4)} {h.file} " +
          term.gray("({h.authors} {if h.authors == 1 { "author" } else { "authors" }}, {h.findings} findings)"),
      )
    }
  }

  findings_list(&o, fs_, limit, min_sev, blames, x)
  o.push("")
  o.join("\n")
}

/// `Scanned 2026-12-08 18:50 UTC · main @ 63db0ac4`, or "" when neither is known.
pub fn scanned(s: model.ScanInfo): str {
  var parts: [str] = []
  if s.time.len() >= 16 { parts.push("Scanned {s.time[0..10]} {s.time[11..16]} UTC") }
  let at = vcs.describe(s)
  if at != "" { parts.push(at) }
  parts.join(" · ")
}

fn pct_color(p: float, text: str): str = if p >= 80.0 {
  term.green(text)
} else if p >= 50.0 {
  term.yellow(text)
} else {
  term.red(text)
}

/// The Tests and Coverage lines of the scorecard.
pub fn tests_lines(t: model.TestStats): [str] {
  var o: [str] = []
  if t.tests == 0 && t.coverage is none && t.mutation is none {
    if t.functions > 0 { o.push("  " + term.bold("Tests") + "      " + term.yellow("no tests found")) }
    return o
  }
  let n = (k: int, one: str) => if k == 1 { "1 {one}" } else { "{k} {one}s" }
  var line = "  " + term.bold("Tests") + "      {n(t.tests, "test")} in {n(t.test_files, "file")}"
  if t.skipped > 0 { line = line + term.yellow(" ({t.skipped} skipped)") }
  if t.functions > 0 {
    line = line + term.gray(" · ") + pct_color(t.referenced_percent, "{t.referenced_percent:.0}%") +
      term.gray(" of functions named in tests")
  }
  o.push(line)
  match t.coverage {
    some(cs) => {
      var c = "  " + term.bold("Coverage") + "   " + pct_color(cs.percent, "{cs.percent:.1}%") +
        " of {thousands(cs.lines)} lines"
      if cs.diff_lines > 0 {
        c = c + term.gray(" · changed lines ") + pct_color(cs.diff_percent, "{cs.diff_percent:.1}%") +
          term.gray(" ({cs.diff_covered}/{cs.diff_lines})")
      }
      if cs.files_missing > 0 { c = c + term.gray(" · {cs.files_missing} files not in the report") }
      c = c + term.gray("  ({cs.sources.join(", ")})")
      o.push(c)
      if cs.stale > 0 {
        o.push("             " + term.yellow("The report is older than {cs.stale} changed file{if cs.stale == 1 { "" } else { "s" }}: regenerate it for accurate numbers"))
      }
    }
    none => {}
  }
  match t.mutation {
    some(m) => o.push(
      "  " + term.bold("Mutation") + "   " + pct_color(m.score, "{m.score:.1}%") +
        " of {m.killed + m.survived} changes caught by the tests" +
        term.gray(" · {m.survived} survived  ({m.sources.join(", ")})"),
    )
    none => {}
  }
  o
}

/// For hooks and CI logs: one line of totals, then the findings.
fn brief(
  s: score.Summary,
  fs_: [model.Finding],
  limit: int,
  min_sev: model.Sev,
  blames: {str: blame.Blame},
  x: Extra,
): str {
  var o: [str] = []
  let n = fs_.filter(f => f.sev.rank() >= min_sev.rank()).len()
  let scope = if x.scope == "" { "" } else { " {x.scope}" }
  o.push(
    term.bold("Sift") +
      term.gray(" · {s.root} · ") +
      "{n} finding{if n == 1 { "" } else { "s" }} at or above {min_sev.name()}{scope}",
  )
  findings_list(&o, fs_, limit, min_sev, blames, x)
  o.join("\n")
}

/// One finding on one line, with a leading mark (`+`, `-`, or spaces): for `sift watch`.
pub fn finding_line(f: model.Finding, mark: str): str {
  let tag = sev_color(f.sev, term.pad_right(f.sev.name().upper(), 8))
  let loc = if f.line > 0 { "{f.file}:{f.line}" } else { f.file }
  "{mark} {tag} {term.bold(loc)}  {clip(f.message, 110)} {term.gray("[{f.rule}]")}"
}

pub fn grade_text(g: str, score: int): str = grade_color(g, "{g} {score}")

fn findings_list(
  o: var [str],
  fs_: [model.Finding],
  limit: int,
  min_sev: model.Sev,
  blames: {str: blame.Blame},
  x: Extra,
) {
  let shown = ordered(fs_).filter(f => f.sev.rank() >= min_sev.rank())
  if x.scope != "" && !x.brief {
    o.push("")
    o.push(
      term.cyan("Showing findings {x.scope}") +
        term.gray("; the scores above cover the whole project"),
    )
  }
  if shown.len() > 0 {
    o.push("")
    let note = if limit > 0 && shown.len() > limit {
      term.gray("  (top {limit} of {shown.len()}; --all shows every one)")
    } else {
      ""
    }
    o.push(term.bold("Findings") + note)
    let list = if limit > 0 { shown.take(limit) } else { shown }
    for f in list {
      let tag = sev_color(f.sev, term.pad_right(f.sev.name().upper(), 8))
      let loc = if f.line > 0 { "{f.file}:{f.line}" } else { f.file }
      o.push("  {tag} {term.gray(term.pad_right(f.category.key(), 8))} {term.bold(loc)}  {f.message} {term.gray("[{f.rule}]")}")
      if f.snippet != "" && f.line > 0 {
        o.push("  " + " ".repeat(18) + term.gray("│ " + clip(f.snippet, 100)))
      }
      match blames.get("{f.file}:{f.line}") {
        some(b) => o.push(
          "  " +
            " ".repeat(18) +
            term.gray("  ") +
            term.dim(term.magenta(clip(blame.line(b), 100))),
        )
        none => {}
      }
    }
  } else if !x.brief {
    o.push("")
    o.push(term.green("No findings at or above {min_sev.name()}. Nice."))
  }
}

pub let VERSION = "0.6.0"
