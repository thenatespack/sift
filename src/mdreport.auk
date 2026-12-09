/// `--markdown <file>`: a short report for pull request comments and CI job summaries
/// (GitHub's $GITHUB_STEP_SUMMARY): the grade, what the findings were narrowed to, a table of
/// findings linked to their lines, and how to fix each rule.

pub let MARKER = "<!-- sift-report -->"

pub struct Input {
  summary: score.Summary,
  findings: [model.Finding],  // the reported ones (after --since, baselines, --author)
  ids: {str: str},            // export.key(finding) -> stable id
  scope: str,                 // what they were narrowed to ("" for everything)
  trend: [history.Entry],
  repo_url: str,              // https://github.com/owner/repo, or ""
  sha: str,                   // the commit the links point at
  paths: {str: str},          // display path -> path from the repository's top
  docs: {str: export.RuleDoc},
  limit: int,                 // most findings in the table (0: all)
  fail_on: model.Sev?,
}

fn icon(s: model.Sev): str = match s {
  Critical => "🟥"
  High => "🟧"
  Medium => "🟨"
  Low => "🟦"
  Info => "⬜"
}

/// Text safe inside a table cell.
fn cell(s: str): str = s.replace("\\", "\\\\").replace("|", "\\|").replace("<", "&lt;").replace(
  "\n",
  " ",
)

/// A link to a line on the forge, or "" when there's no way to make one.
pub fn line_url(repo: str, sha: str, path: str, line: int): str {
  if repo == "" || sha == "" { return "" }
  let p = path.replace(" ", "%20").replace("#", "%23")
  let anchor = if line > 0 { line } else { 0 }
  if repo.starts_with("https://gitlab.com/") {
    "{repo}/-/blob/{sha}/{p}" + if anchor > 0 { "#L{anchor}" } else { "" }
  } else if repo.starts_with("https://bitbucket.org/") {
    "{repo}/src/{sha}/{p}" + if anchor > 0 { "#lines-{anchor}" } else { "" }
  } else if repo.starts_with("https://codeberg.org/") {
    "{repo}/src/commit/{sha}/{p}" + if anchor > 0 { "#L{anchor}" } else { "" }
  } else {
    "{repo}/blob/{sha}/{p}" + if anchor > 0 { "#L{anchor}" } else { "" }
  }
}

fn plural(n: int, one: str, many: str): str = if n == 1 { "1 {one}" } else { "{n} {many}" }

pub fn render(i: Input): str {
  let s = i.summary
  var o: [str] = [MARKER]
  var head = "## Sift: {s.grade} · {s.overall}/100"
  if i.trend.len() >= 2 {
    let d = i.trend[i.trend.len() - 1].overall - i.trend[i.trend.len() - 2].overall
    if d != 0 { head = head + " ({if d > 0 { "+" } else { "" }}{d} since the last recorded run)" }
  }
  o.push(head)
  o.push("")

  let fs_ = report.ordered(i.findings)
  let failing = match i.fail_on {
    some(t) => fs_.filter(f => f.sev.rank() >= t.rank()).len()
    none => 0
  }
  let what = if i.scope == "" { "" } else { " {i.scope}" }
  if fs_.len() == 0 {
    o.push("✅ No findings{what}.")
  } else {
    let counts = model.SEVERITIES.map(v => (v, fs_.filter(f => f.sev == v).len())).filter(
      p => p.1 > 0,
    ).map(p => "{p.1} {p.0.name()}").join(", ")
    let status = if failing > 0 {
      "❌ {plural(failing, "finding", "findings")} at or above the `--fail-on` threshold. "
    } else {
      ""
    }
    o.push("{status}**{plural(fs_.len(), "finding", "findings")}**{what}: {counts}.")
  }
  o.push("")

  // Scorecard of the whole project.
  o.push("| " + s.cats.map(c => c.name).join(" | ") + " | Fix time |")
  o.push("|" + s.cats.map(_ => " :-: |").join("") + " :-: |")
  o.push(
    "| " +
      s.cats.map(c => "{c.grade} · {c.score}").join(" | ") +
      " | {score.duration(s.debt_minutes)} ({s.debt_rating}) |",
  )
  o.push("")

  // Tests and coverage.
  let t = s.tests
  var tl: [str] = []
  if t.tests > 0 || t.coverage is some(_) {
    tl.push("**Tests:** {t.tests} in {plural(t.test_files, "file", "files")}" + if t.skipped > 0 { " ({t.skipped} skipped)" } else { "" })
  }
  match t.coverage {
    some(cs) => {
      var c = "**Coverage:** {cs.percent:.1}% of lines"
      if cs.diff_lines > 0 { c = c + " · **changed lines: {cs.diff_percent:.1}%** ({cs.diff_covered}/{cs.diff_lines})" }
      if cs.stale > 0 { c = c + " · ⚠️ report older than {cs.stale} changed files" }
      tl.push(c)
    }
    none => if t.functions > 0 && t.tests > 0 {
      tl.push("{t.referenced_percent:.0}% of functions are named in tests")
    }
  }
  match t.mutation {
    some(m) => tl.push("**Mutation score:** {m.score:.1}% ({m.survived} of {m.killed + m.survived} changes survived)")
    none => {}
  }
  if tl.len() > 0 {
    o.push(tl.join(" · "))
    o.push("")
  }

  if fs_.len() > 0 {
    let shown = if i.limit > 0 { fs_.take(i.limit) } else { fs_ }
    o.push("| | Where | Finding | Rule |")
    o.push("| - | - | - | - |")
    for f in shown {
      let path = i.paths.get(f.file) else f.file
      let place = if f.line > 0 { "{path}:{f.line}" } else { path }
      let url = line_url(i.repo_url, i.sha, path, f.line)
      let where_ = if url == "" { "`{cell(place)}`" } else { "[`{cell(place)}`]({url})" }
      let (title, fix) = export.split_message(f.message)
      let fix_text = if fix == "" { export.default_fix(f.rule) } else { fix }
      let body = if fix_text == "" { cell(title) } else { "{cell(title)}<br><sub>{cell(fix_text)}</sub>" }
      o.push("| {icon(f.sev)} {f.sev.name()} | {where_} | {body} | `{f.rule}` |")
    }
    if shown.len() < fs_.len() {
      o.push("")
      o.push("_…and {fs_.len() - shown.len()} more; the full list is in the JSON, SARIF or HTML report._")
    }
    // How to fix each rule, folded away.
    let documented = shown.map(f => f.rule).unique().filter(r => i.docs.contains(r))
    if documented.len() > 0 {
      o.push("")
      o.push("<details><summary>About these rules</summary>")
      o.push("")
      for r in documented {
        let d = i.docs[r]
        o.push("#### `{r}`")
        o.push("")
        o.push(d.help)
        o.push("")
      }
      o.push("</details>")
    }
  }
  o.push("")
  let at = report.scanned(s.scan)
  let stamp = if at != "" { "{at} · " } else { "" }
  o.push("<sub>Sift {report.VERSION} · {stamp}{s.files} files · {s.loc} lines of code · `sift explain <rule>` for details</sub>")
  o.join("\n") + "\n"
}

fn sample(rule: str, sev: model.Sev, line: int): model.Finding = model.Finding {
  rule,
  category: model.Security,
  sev,
  file: "src/app.py",
  line,
  message: "SQL built with string formatting; use parameterized queries",
  snippet: "",
  effort: 10,
}

test "links follow the forge" {
  assert line_url("https://github.com/o/r", "abc", "src/a b.py", 3) ==
    "https://github.com/o/r/blob/abc/src/a%20b.py#L3"
  assert line_url("https://gitlab.com/o/r", "abc", "a.py", 3) == "https://gitlab.com/o/r/-/blob/abc/a.py#L3"
  assert line_url("", "abc", "a.py", 3) == ""
}

test "markdown report" {
  let s = score.summarize("p", "/p", [], [], 0)
  let md = render(Input {
    summary: s,
    findings: [sample("py-sql-format", model.High, 4), sample("py-eval", model.Low, 9)],
    ids: {},
    scope: "on lines changed since origin/main",
    trend: [],
    repo_url: "https://github.com/o/r",
    sha: "abc",
    paths: {"src/app.py": "svc/src/app.py"},
    docs: {},
    limit: 1,
    fail_on: some(model.High),
  })
  assert md.starts_with(MARKER)
  assert md.contains("❌ 1 finding at or above")
  assert md.contains("**2 findings** on lines changed since origin/main: 1 high, 1 low.")
  assert md.contains("[`svc/src/app.py:4`](https://github.com/o/r/blob/abc/svc/src/app.py#L4)")
  assert md.contains("<sub>use parameterized queries</sub>")
  assert md.contains("…and 1 more")
}
