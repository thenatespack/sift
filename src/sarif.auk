/// SARIF 2.1.0 output, the format GitHub code scanning, VS Code's SARIF viewer and most CI
/// dashboards read. Each finding becomes a result with its rule, severity, location and Sift's
/// stable id as a fingerprint, so code scanning tracks it across commits.

fn s(x: str): Value = Value.Str(x)
fn n(x: int): Value = Value.Int(x)

fn obj(kvs: [(str, Value)]): Value {
  var m: {str: Value} = {}
  for (k, v) in kvs { m[k] = v }
  Value.Map(m)
}

fn text(x: str): Value = obj([("text", s(x))])

fn level(sev: model.Sev): str = match sev {
  Critical | High => "error"
  Medium => "warning"
  _ => "note"
}

/// GitHub's security-severity: 9+ critical, 7+ high, 4+ medium, else low.
fn security_severity(sev: model.Sev): str = match sev {
  Critical => "9.5"
  High => "8.0"
  Medium => "5.5"
  Low => "3.0"
  Info => "1.0"
}

/// A relative path as a URI reference.
fn uri(path: str): str = path.replace("%", "%25").replace(" ", "%20").replace("#", "%23")

pub struct Input {
  findings: [model.Finding],
  ids: {str: str},    // export.key(finding) -> stable id
  cwes: {str: str},   // rule -> CWE, from extensions (built-ins come from rules.cwe)
  paths: {str: str},  // display path -> path from the repository's top
  blames: {str: blame.Blame},
  help: {str: str},   // rule -> Markdown documentation (sift explain)
  scan: model.ScanInfo,
  repo_url: str,      // the repository's web URL, "" when unknown
}

pub fn render(i: Input): str {
  // One rule entry per rule used, at its worst severity.
  var worst: {str: model.Finding} = {}
  for f in i.findings {
    match worst.get(f.rule) {
      some(w) => if f.sev.rank() > w.sev.rank() { worst[f.rule] = f }
      none => worst[f.rule] = f
    }
  }
  let ids = worst.keys().sort()
  var index: {str: int} = {}
  var rules_out: [Value] = []
  for id in ids {
    let f = worst.get(id) else { continue }
    let cwe = i.cwes.get(id) else rules.cwe(id)
    var tags = [s(f.category.key())]
    if cwe != "" { tags.push(s("external/cwe/" + cwe.lower())) }
    var props = [("tags", Value.List(tags)), ("category", s(f.category.key()))]
    if f.category == model.Security {
      props.push(("security-severity", s(security_severity(f.sev))))
    }
    var fields = [
      ("id", s(id)),
      ("name", s(id)),
      ("shortDescription", text(f.message.split("; ").first() else f.message)),
      ("defaultConfiguration", obj([("level", s(level(f.sev)))])),
      ("properties", obj(props)),
    ]
    match i.help.get(id) {
      some(md) => fields.push(("help", obj([("text", s(md)), ("markdown", s(md))])))
      none => {}
    }
    if cwe.starts_with("CWE-") {
      fields.push(("helpUri", s("https://cwe.mitre.org/data/definitions/{cwe[4..cwe.len()]}.html")))
    }
    index[id] = rules_out.len()
    rules_out.push(obj(fields))
  }

  var results: [Value] = []
  for f in report.ordered(i.findings) {
    let path = i.paths.get(f.file) else f.file
    var phys = [("artifactLocation", obj([("uri", s(uri(path))), ("uriBaseId", s("%SRCROOT%"))]))]
    if f.line > 0 {
      phys.push(("region", obj([("startLine", n(f.line))])))
    }
    var props = [
      ("category", s(f.category.key())),
      ("severity", s(f.sev.name())),
      ("effortMinutes", n(f.effort)),
    ]
    match i.blames.get("{f.file}:{f.line}") {
      some(b) => if b.commit != "" {
        props.push(("commit", s(b.sha)))
        props.push(("author", s(b.author)))
      }
      none => {}
    }
    results.push(
      obj([
        ("ruleId", s(f.rule)),
        ("ruleIndex", n(index.get(f.rule) else 0)),
        ("level", s(level(f.sev))),
        ("message", text(f.message)),
        ("locations", Value.List([obj([("physicalLocation", obj(phys))])])),
        ("partialFingerprints", obj([("siftFindingId/v1", s(i.ids.get(export.key(f)) else ""))])),
        ("properties", obj(props)),
      ]),
    )
  }

  let run = obj([
    (
      "tool",
      obj([
        (
          "driver",
          obj([
            ("name", s("Sift")),
            ("version", s(report.VERSION)),
            ("semanticVersion", s(report.VERSION)),
            ("rules", Value.List(rules_out)),
          ]),
        ),
      ]),
    ),
    (
      "originalUriBaseIds",
      obj([("%SRCROOT%", obj([("description", text("The repository's top folder"))]))]),
    ),
    ("results", Value.List(results)),
  ] + if i.scan.time != "" {
    [("invocations", Value.List([obj([("executionSuccessful", Value.Bool(true)), ("startTimeUtc", s(i.scan.time))])]))]
  } else {
    []
  } + if i.scan.commit != "" && i.repo_url != "" {
    [(
      "versionControlProvenance",
      Value.List([obj([("repositoryUri", s(i.repo_url)), ("revisionId", s(i.scan.commit))] +
        if i.scan.branch != "" { [("branch", s(i.scan.branch))] } else { [] })]),
    )]
  } else {
    []
  })
  json.pretty(
    obj([
      ("$schema", s("https://json.schemastore.org/sarif-2.1.0.json")),
      ("version", s("2.1.0")),
      ("runs", Value.List([run])),
    ]),
  )
}

test "sarif shape" {
  let f = model.Finding {
    rule: "py-eval",
    category: model.Security,
    sev: model.High,
    file: "src/app.py",
    line: 3,
    message: "eval() runs arbitrary code; use ast.literal_eval",
    snippet: "eval(x)",
    effort: 15,
  }
  let out = render(Input {
    findings: [
      f,
      model.Finding { line: 0, rule: "long-file", category: model.Quality, sev: model.Low, ..f },
    ],
    ids: {export.key(f): "py-eval-1234abcd"},
    cwes: {},
    paths: {"src/app.py": "svc/src/app.py"},
    blames: {},
    help: {"py-eval": "**eval() runs arbitrary code**"},
    scan: model.ScanInfo {
      time: "2026-12-08T18:50:12Z",
      commit: "63db0ac4e1",
      short_commit: "63db0ac4",
      branch: "main",
      dirty: false,
    },
    repo_url: "https://github.com/acme/svc",
  })
  let v = json.parse(out)?
  let txt = json.str(v)
  assert txt.contains("\"version\":\"2.1.0\"")
  assert txt.contains("svc/src/app.py")
  assert txt.contains("py-eval-1234abcd")
  assert txt.contains("\"security-severity\":\"8.0\"")
  assert txt.contains("external/cwe/cwe-95")
  assert txt.contains("eval() runs arbitrary code**")
  assert txt.contains("\"startTimeUtc\":\"2026-12-08T18:50:12Z\"")
  assert txt.contains("\"revisionId\":\"63db0ac4e1\"")
  assert txt.contains("\"branch\":\"main\"")
}

test "iso times" {
  assert blame.iso(0) == "1970-01-01T00:00:00Z"
  assert blame.iso(1796755812) == "2026-12-08T18:50:12Z"
}
