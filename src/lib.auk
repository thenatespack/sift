/// Sift as a library: code quality, code smells, tech debt and security for Auk programs to
/// run themselves. The `sift` command is built from src/main.auk in this same package.
///
///   let r = sift.scan("path/to/project", sift.DEFAULTS)?
///   print("{r.summary.grade} {r.summary.overall}/100, {r.findings.len()} findings")
///   for f in sift.check("app.py", "eval(input())") { print("{f.line}: {f.message}") }
///
/// Findings are `sift.model.Finding` (rule, category, sev, file, line, message, snippet,
/// effort); scores are `sift.score.Summary`.

pub struct Options {
  limits: checks.Limits,       // complexity, function length, parameters, ...
  ignore: [str],               // path patterns to skip, like .gitignore
  disable: [str],              // rule ids switched off
  severity: {str: model.Sev},  // rule id -> severity to use instead
  extensions: [str],           // extension files or folders to load after the built-in ones
  user_extensions: bool,       // also ~/.config/sift/extensions and <path>/.sift/extensions
  coverage: [str],             // coverage reports to read (LCOV, Cobertura, Go, JaCoCo)
  overrides: [config.Override],  // settings for some paths ([[override]] in .sift.toml)
  anchor: str,                 // absolute folder `ignore` and override paths start from ("": the scanned folder)
}

pub let DEFAULTS = Options {
  limits: checks.DEFAULT_LIMITS,
  ignore: [],
  disable: [],
  severity: {},
  extensions: [],
  user_extensions: false,
  coverage: [],
  overrides: [],
  anchor: "",
}

/// A scan's results.
pub struct Report {
  summary: score.Summary,     // scores, grades, debt, hotspots
  findings: [model.Finding],  // most severe first
  sources: [model.Source],    // the files read
  functions: {str: int},      // functions found per file
  registry: ext.Registry,     // languages and rules used
  suppressions: [ignores.Directive],  // suppression comments and what they hid
}

/// The settings in the project's .sift.toml (DEFAULTS when there is none), to pass to scan.
pub fn settings(path: str): Options! uses fs, env, proc {
  let abs = scan.absolute(path)
  let file = config.find(abs) else { return DEFAULTS }
  let c = config.load(file)?
  Options {
    limits: c.limits,
    ignore: c.ignore,
    disable: c.disable,
    severity: c.severity,
    overrides: c.overrides,
    anchor: scan.absolute(file).split("/").take(scan.absolute(file).split("/").len() - 1).join("/"),
    ..DEFAULTS,
  }
}

/// Scans a folder or file. Nothing from git (blame, history) is involved.
pub fn scan(path: str, o: Options): Report! uses fs, env, proc {
  if !fs.exists(path) { return fail("no such file or directory: {path}") }
  let abs = scan.absolute(path)
  let reg = ext.load(ext.discover(abs, o.extensions, o.user_extensions))
  let cov = coverage.load(o.coverage)?
  let an = scan.analyze(path, abs, reg, scan.Settings {
    limits: o.limits,
    ignore: o.ignore,
    disable: o.disable,
    severity: o.severity,
    require_reason: false,
    cache: false,
    coverage: cov,
    mutation: [],
    jobs: 0,
    overrides: o.overrides,
    anchor: o.anchor,
    rel: {},
  }, {})
  Report {
    summary: score.Summary {
      tests: an.tests,
      // The commit; library callers without the `time` effect get no timestamp.
      scan: match blame.repo_root(abs) {
        some(t) => vcs.head(t, "", "")
        none => model.NO_SCAN
      },
      ..score.summarize(scan.project_name(abs), abs, an.srcs, an.findings, an.nfuncs),
    },
    findings: report.ordered(an.findings),
    sources: an.srcs,
    functions: an.funcs_per_file,
    registry: reg,
    suppressions: an.suppressions,
  }
}

/// Checks one file's text without reading anything from disk; `name` picks the language by
/// its extension ("app.py", "Dockerfile"). Built-in rules and extensions, default limits.
pub fn check(name: str, text: str): [model.Finding] {
  let reg = ext.builtin()
  let src = walk.from_text(name, name, text, reg.langs)
  report.ordered(
    scan.findings_in([src], reg, scan.Settings {
      limits: checks.DEFAULT_LIMITS,
      ignore: [],
      disable: [],
      severity: {},
      require_reason: false,
      cache: false,
      coverage: [],
      mutation: [],
      jobs: 1,
      overrides: [],
      anchor: "",
      rel: {},
    }, {}).findings,
  )
}

/// The report as JSON (schema "sift-report/1", as `sift --json` writes it).
pub fn json(r: Report): str = export.render(
  export.Input {
    summary: r.summary,
    findings: r.findings,
    srcs: r.sources,
    funcs_per_file: r.functions,
    cwes: ext.cwes(r.registry),
    ext_files: r.registry.files,
    blames: {},
    repo_url: "",
    ids: export.ids(r.findings, {}),
    scope: "",
    history: [],
    suppressions: r.suppressions,
    docs: explain.docs_for(r.findings, r.registry),
  },
  export.Options {
    context: 2,
    limit: 0,
    min_sev: model.Info,
    compact: false,
    redact: true,
    all_files: true,
  },
)

/// The findings as SARIF 2.1.0 (as `sift --sarif` writes it).
pub fn sarif(r: Report): str = sarif.render(sarif.Input {
  findings: r.findings,
  ids: export.ids(r.findings, {}),
  cwes: ext.cwes(r.registry),
  paths: {},
  blames: {},
  scan: r.summary.scan,
  repo_url: "",
  help: {
    var m: {str: str} = {}
    for k, d in explain.docs_for(r.findings, r.registry) { m[k] = d.help }
    m
  },
})

test "check finds problems in text" {
  let fs_ = check(
    "app.py",
    "import os\n\ndef run(cmd):\n    os.system(cmd)\n    return eval(cmd)\n",
  )
  assert fs_.any(f => f.rule == "py-eval" && f.line == 5)
  assert fs_.any(f => f.rule == "py-os-system")
  assert check("app.py", "x = 1\n").len() == 0
}

test "check uses the built-in extensions" {
  assert check("Dockerfile", "FROM node:latest\n").any(f => f.rule == "docker-latest-tag")
  assert check("main.go", "package main\nimport \"crypto/md5\"\nvar h = md5.New()\n").len() > 0
}

test "check uses the bundled Ruby, PHP, C#, Kotlin, Terraform and Kubernetes rules" {
  let has = (path: str, text: str, rule: str) => check(path, text).any(f => f.rule == rule)
  assert has("x.rb", "data = Marshal.load(blob)\n", "ruby-marshal-load")
  assert has("x.php", "<?php\n$cart = unserialize($_COOKIE['cart']);\n", "php-unserialize")
  assert has("x.cs", "var o = new BinaryFormatter().Deserialize(s);\n", "cs-insecure-deserialization")
  assert has("x.kt", "val name = user!!.name\n", "kt-not-null-assertion")
  assert has("main.tf", "  publicly_accessible = true\n", "tf-publicly-accessible")
  assert has("pod.yaml", "spec:\n  hostNetwork: true\n", "k8s-host-namespace")
  // Kubernetes rules only match pod-spec keys, so other YAML stays quiet.
  assert !has("site.yml", "title: Blog\nimage: logo.png\n", "k8s-image-unpinned")
}

test "check reads Elixir" {
  let fs_ = check("lib/accounts.ex", "defmodule A do\n  def run(cmd), do: System.shell(cmd)\n  defp unused(x), do: x\nend\n")
  assert fs_.any(f => f.rule == "ex-shell")
  assert fs_.any(f => f.rule == "dead-code")
}
