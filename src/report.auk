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

  if s.hotspots.len() > 0 {
    o.push("")
    o.push(term.bold("Hotspots") + term.gray("  (files with the most weighted findings)"))
    for h in s.hotspots.take(5) {
      o.push("  {term.pad_left(str(h.penalty), 5)}  {h.file} {term.gray("({h.count})")}")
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

pub let VERSION = "0.2.1"
