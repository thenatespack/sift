# Sift

One pass over a codebase for **code quality, code smells, tech debt and security
vulnerabilities**, written in Auk. Reads Python, JavaScript, TypeScript, Rust and Auk out of the box, plus Go,
Java, C, C++, Metal, Swift, shell scripts, Dockerfiles and GitHub Actions workflows through bundled
[extensions](#extensions), or any language you add. It also scans config files (`.env`, YAML,
JSON, TOML…) for committed secrets, and git history for secrets that were removed but never rotated.

```
./install.sh                       # from a checkout: test, build, install to ~/.local/bin/sift
sift path/to/project              # terminal report
sift . --html report.html         # plus an HTML dashboard
sift . --json report.json         # plus machine-readable JSON (--json - for stdout only)
sift . --agent                    # compact JSON on stdout for Claude and other agents
sift . --fail-on high             # exit 1 if anything is high or critical (CI gate)
sift . --since origin/main        # only what this branch changed
sift . --sarif sift.sarif         # for GitHub code scanning and editors
sift init ci                      # GitHub Actions workflow; also: init hook, init config
```

Try it on the deliberately bad code in `samples/`: `sift samples`.

### Installing from rpm

Sift is published on [rpm](https://rpm.auk-lang.org/packages/sift) as source. raft fetches
packages into a project, so fetch it into a scratch one (allowing the effects sift uses), then
build it:

```
raft new sift_build && cd sift_build
sed -i.bak 's/^effects = .*/effects = ["fs", "env", "proc", "time"]/' raft.toml
raft add sift
cd .raft/sift && raft install && auk build src/main.auk -o ~/.local/bin/sift
```

The built-in extensions are part of the program, so nothing else needs copying.

### Using Sift from Auk code

The package is also a library. Add it with `raft add sift`; your project's `effects` must
allow `fs`, `env`, `proc` and `time`.

```auk
let r = sift.scan("path/to/project", sift.DEFAULTS)?      // or sift.settings(path)? for .sift.toml
print("{r.summary.grade} {r.summary.overall}/100, {r.findings.len()} findings")
for f in sift.check("app.py", source_text) {             // text in memory, no disk access
  print("{f.line}: {f.message} [{f.rule}]")
}
fs.write("report.json", sift.json(r))?                   // or sift.sarif(r)
```

`sift.Options` holds `limits`, `ignore`, `disable`, `severity`, `extensions` and
`user_extensions`. Findings are `sift.model.Finding`; scores are `sift.score.Summary`. Library
scans don't use git (no blame, history or `--since`).

## What it checks

| Category | Checks |
|---|---|
| **Security** | Secrets (AWS, GitHub, Slack, Stripe, Google keys, private keys, JWTs, credentials in URLs, hard-coded passwords, `.env` values) · injection (`eval`/`exec`, shell commands, SQL built from strings) · unsafe deserialization (`pickle`, `yaml.load`) · TLS verification off · weak hashes (MD5/SHA-1) · predictable randomness for tokens · XSS sinks (`innerHTML`, `document.write`, `dangerouslySetInnerHTML`) · tokens in `localStorage` · plain-HTTP URLs · Auk FFI bindings and shell calls · Rust `unsafe` without a `// SAFETY:` comment, `transmute`, `static mut`, TLS checks off, `format!`-built SQL |
| **Quality** | Cyclomatic complexity, function length, parameter count, file length, duplicated blocks across files |
| **Code smells** | Deep nesting · bare/empty `except`/`catch` · mutable default args · wildcard imports · globals · `==` vs `===` · `var` · `any` · leftover `console.log`/`debugger`/`peek` · Auk `!` unwraps · Rust `unwrap()`, `panic!`, `dbg!`, `mem::forget` · mixed indentation · long lines |
| **Tech debt** | `TODO`/`FIXME`/`HACK`/`XXX`/`BUG` notes · commented-out code · checker suppressions (`@ts-ignore`, `eslint-disable`, `# type: ignore`, `noqa`) · Rust `#[allow(..)]` · unfilled Auk `??` holes and Rust `todo!`/`unimplemented!` |

Comments and string contents are stripped before keyword checks (Rust raw strings and lifetimes included), so `"eval("` in a string or
a comment doesn't fire, and code examples in doc comments don't count as commented-out code. String interpolations (`"{expr}"`, `` `${expr}` ``) count as code.
Test code (test files, Auk `test` blocks, Rust `#[cfg(test)]`/`#[test]` items) is exempt from rules that are normal there.
`node_modules`, `.venv`, `dist`, `build`, `vendor`, `_vendor` and hidden folders are skipped.

## Only new findings

On an existing codebase most findings are old, and a list of thousands gets ignored. Three
ways to see only what's new:

- **`--since <ref>`** reports findings on lines changed since a branch or commit (from its
  merge base with HEAD), including uncommitted and untracked work: what a pull request would add.
  `sift . --since origin/main --fail-on high` is a CI gate that doesn't demand a cleanup first.
- **`--staged`** does the same for the staged changes only, for pre-commit hooks.
- **Baselines**: `sift . --save-baseline .sift/baseline.json` records every current finding as
  known; `--baseline .sift/baseline.json` (or `baseline = ...` in `.sift.toml`) then hides them
  and says how many were fixed since. Findings are matched by their stable id (rule, file and
  the line's text), so they survive lines moving; editing the line makes it new again.

Scores always describe the whole project; the report says what the list was narrowed to.

## CI and hooks

- **`sift init ci`** writes `.github/workflows/sift.yml`: pull requests are scanned with
  `--since` and fail on high or critical findings; pushes to `main` get a full scan. Results go to
  GitHub code scanning as SARIF and the HTML dashboard is uploaded as a build artifact. Edit its
  **Install sift** step: the runner needs a way to get sift (build it with `./install.sh`, or
  download a binary you publish). Code scanning on private repositories needs GitHub Advanced
  Security.
- **`sift init hook`** installs a git pre-commit hook that blocks a commit adding high or
  critical findings to its staged lines (`git commit --no-verify` skips it once).
- **`sift init config`** writes a commented `.sift.toml`.

None of them overwrite an existing file unless you add `--force`.

**SARIF** (`--sarif <file>`) is the standard format for code scanning: GitHub shows findings as
pull request annotations, and VS Code's SARIF viewer shows them inline. Each result carries
its rule, CWE, severity, location (from the repository's top) and Sift's stable id as a
fingerprint.

## Project config

`.sift.toml` in the scanned folder, or any folder up to the repository's top, holds the
team's settings. Flags override it; `--config <file>` picks another file and `--no-config`
ignores it.

```toml
ignore = ["generated/", "*.pb.go", "/docs/"]   # like .gitignore
disable = ["too-many-params"]
min = "low"
fail_on = "high"
baseline = ".sift/baseline.json"   # relative to this file
since = "origin/main"
history = true                     # record each run for the trend
blame = true
churn_months = 12                  # change hotspots look this far back (0: off)

[limits]
complexity = 10
function_lines = 50
params = 5
nesting = 4
file_lines = 500
line_length = 120
duplicate_lines = 6

[severity]
"rs-unwrap" = "info"               # a different severity for a rule
```

Ignore patterns: a name matches anywhere (`*.pb.go`, `generated/`), a leading or inner `/`
anchors to the config's folder (`/docs/`, `src/gen/**`), `**` spans folders.

## Change hotspots and trends

**Change hotspots** rank files by *commits in the last 12 months × complexity*. A complex file
nobody touches is fine; a complex file changed every week is where bugs come from, and where
refactoring pays off. They're in the terminal report, the dashboard and `summary.churn` in the
JSON, with commit counts, authors and findings per file.

**Trends**: `--record` (or `history = true`) appends each run's scores to
`.sift/history.jsonl`. Re-runs on the same commit and day replace the last entry instead of
piling up. When the file exists, the terminal shows a sparkline and the change since the last
run, and the dashboard draws the overall score over time, with a table view. Commit the file to
share the trend.

## Secrets

Besides known key formats (AWS, GitHub, Slack, Stripe, Google, private keys, JWTs, URLs with
passwords…), Sift flags **random-looking values assigned to secret-sounding names**
(`PAYMENT_TOKEN = "q8Zr2LkP…"`): long, mixed letters and digits, high entropy, with the name
just before the value. Hashes, UUIDs, repeated filler, identifiers and placeholders
(`example`, `your-token`, `xxxx`) don't count.

**`--scan-history`** reads the lines added by the last 1,000 commits on every branch
(`--history-commits N` for more) and reports secrets that are **no longer in the code but still in
git history**, with the commit and person that added them. Deleting a committed key doesn't make
it secret again: every clone has it. Revoke and rotate it.

Secret values are masked in JSON and HTML output (`--show-secrets` turns that off).

## Blame

Inside a git repository, every finding with a line number shows who last changed that
line, when, and in which commit:

```
  HIGH     security src/api.py:88  SQL built with string formatting; use parameterized queries [py-sql-format]
                    │ cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
                      4f2a9c1d · Ada Lovelace · 2024-03-01 · Add user lookup endpoint
```

Lines with uncommitted changes say "not committed yet".

**By contributor.** `--author <name>` keeps only findings on lines last changed by that
person. It matches any part of the name or email, in any case, so `--author grace` covers both
"Grace Hopper" and "Grace H." commits under one email. Scores still describe the whole
project. It works with the terminal report, `--json`, `--agent`, `--html` and `--fail-on`, so
`sift --author "$(git config user.email)" --fail-on high` checks only your own lines.

**In the HTML dashboard:**
- a **Last change** column shows the commit, author, date and message
- a **Contributors** panel lists each person's findings by severity, with their number of
  commits and latest date
- a **contributor dropdown** filters the table; people are grouped by email, so name changes
  don't split them
- clicking a **name** filters to that person, and clicking a **commit hash** filters to that
  commit
- with a GitHub, GitLab, Bitbucket or Codeberg `origin`, **↗** opens the commit on the web
- filters are kept in the URL (`report.html#author=ada%40acme.dev`), so a filtered view can be
  bookmarked or shared

The JSON adds `"blame": {"commit", "sha", "author", "email", "date", "summary"}` per finding
(`null` for untracked files and whole-file findings) and a top-level `repo_url`.

Only the findings that are actually shown or exported get blamed, and only their own lines
(`git blame -L`). Untracked files are skipped, and at most 500 files are blamed per run.
Blame adds about a second for a thousand findings. Outside a repository, or without git,
it's silently off. Turn it off with `--no-blame`.

## JSON for agents

`sift . --agent` prints one line of JSON on stdout, built for Claude and other agents or
scripts to act on. It lists the most severe findings first: low severity and above, at most
100, each with 3 lines of code before and after. `truncated` says how many more there were.
Adjust it with `--min`, `--limit N` (`--all` for no limit) and `--context N`.
`--json <file>` writes the same schema, indented, with every finding and file.

```json
{
  "schema": "sift-report/1",
  "tool": "sift", "version": "0.2.0", "root": "my-app", "root_path": "/Users/me/code/my-app",
  "filters": { "min_severity": "low", "limit": 100, "context": 3 },
  "summary": { "overall": 72, "grade": "C", "loc": 4210, "files": 31, "functions": 240,
               "cats": [{ "key": "security", "score": 65, "grade": "D", "count": 3, ... }],
               "by_sev": { "critical": 0, "high": 2, ... },
               "debt_minutes": 960, "debt_ratio": 0.031, "debt_rating": "A",
               "hotspots": [{ "file": "src/api.py", "penalty": 34, "count": 9 }], ... },
  "files": [{ "path": "src/api.py", "language": "Python", "loc": 312, "functions": 18,
              "findings": 9, "penalty": 34 }],
  "findings": [{
    "id": "py-sql-format-1f3a9c02",
    "rule": "py-sql-format", "category": "security", "severity": "high", "cwe": "CWE-89",
    "file": "src/api.py", "line": 88,
    "title": "SQL built with string formatting",
    "fix": "use parameterized queries",
    "message": "SQL built with string formatting; use parameterized queries",
    "snippet": "cursor.execute(f\"SELECT * FROM users WHERE id = {uid}\")",
    "context": [{ "line": 85, "text": "def get_user(uid):" }, ...],
    "effort_minutes": 30,
    "blame": { "commit": "4f2a9c1d", "sha": "4f2a9c1d…", "author": "Ada Lovelace", "email": "ada@example.com",
               "date": "2024-03-01", "summary": "Add user lookup endpoint" }
  }],
  "truncated": 0
}
```

- `id` stays the same across runs and when lines move: it hashes the rule, the file and the
  offending line's text. Use it to track or deduplicate findings.
- `category` is `security`, `quality`, `smell` or `debt`. `severity` is `critical`, `high`,
  `medium`, `low` or `info`. `line` is 1-based, and 0 means the whole file.
- `cwe` is set for security findings.
- Secret values are masked in `snippet` and `context` (for example `AKIA****`), so reports
  can be pasted into an AI chat or CI log safely. `--show-secrets` turns masking off.
- In agent mode, `files` lists only files that have findings in the output.

To have Claude Code use it, add this to your project's `CLAUDE.md`: *"Run `sift . --agent`
to find code quality, tech debt and security issues; fix by severity, using each finding's
`fix` and `context`."*

## Extensions

Add languages, add or change rules, and switch rules off with TOML files. No rebuild is
needed. Sift loads, in this order:

1. The **built-in extensions**: the files in `extensions/` (Go, Java, C, C++, Metal, Swift,
   Shell, Dockerfile, GitHub Actions), compiled into sift by `scripts/bundle_extensions.py`
   (`install.sh` runs it). After editing one, reinstall.
2. `~/.config/sift/extensions/*.toml`: yours, for every project.
3. `<scanned folder>/.sift/extensions/*.toml`: the project's own, so they can be committed
   and shared with the team.
4. `--ext <file or folder>`, which you can repeat. `--no-ext` skips 2 and 3.

A file of yours named like a built-in one (say `go.toml` with your changes) replaces the
built-in language and any rules with the same ids.

A rule with the same `id` as an earlier one, built-in or from another file, replaces it.
A language with the same name replaces an earlier one. A broken file is reported on stderr,
along with the reason, and skipped. `sift --list` shows every language, rule and loaded
file. Extension files are only data (patterns and settings), so loading a project's own
extensions runs no code.

### Bundled extensions

| Extension | Files | Rules |
|---|---|---|
| `go.toml` | `.go` | shell exec, `fmt.Sprintf` SQL, `InsecureSkipVerify`, MD5/SHA-1, `math/rand` secrets, `unsafe`, discarded errors, `panic`, `nolint` |
| `java.toml` | `.java` | SQL concatenation, `Runtime.exec`, `ObjectInputStream`, weak hashes, `Random` secrets, hostname verification off, empty catch, `printStackTrace`, `System.out` |
| `c.toml` | `.c` | `gets`, `strcpy`/`strcat`, `sprintf`, `scanf %s`, variable format strings, `strncpy`, `alloca`, `system`/`popen`, shell `exec`, `rand` secrets, MD5/SHA-1, TLS verify off, `tmpnam`/`mktemp`, `atoi`, `strtok`, warning suppressions. These also apply to C++ |
| `cpp.toml` | `.cpp .cc .cxx .hpp .hh .h …` | `delete`, `new`, `shared_ptr(new …)`, `reinterpret_cast`, `const_cast`, `using namespace std`, empty catch, pointer and length pairs |
| `swift.toml` | `.swift` | `try!`, force unwraps and casts, `fatalError`, `unsafeBitCast`, unsafe pointers, MD5/SHA-1, trusting server certificates unchecked, secrets in `UserDefaults`, interpolated SQL and JavaScript, `print`/`NSLog`, empty catch, SwiftLint suppressions |
| `shell.toml` | `.sh .bash .zsh .ksh` | `curl … \| sh`, TLS checks off, `chmod 777`, `eval`, `rm -rf "$VAR/"*` without `${VAR:?}`, fixed `/tmp` names, backticks. The download, TLS, chmod and rm rules also check Dockerfiles and workflows |
| `dockerfile.toml` | `Dockerfile`, `Containerfile`, `*.dockerfile` | `:latest` base images, `ADD` from URLs, secrets in `ENV`/`ARG`, `USER root`, `sudo`, package upgrades |
| `github-actions.toml` | `.github/workflows/*.yml`, `action.yml` | script injection from `${{ github.event… }}`, third-party actions not pinned to a SHA, `pull_request_target`, `permissions: write-all`, `secrets: inherit`, `::set-env` |
| `metal.toml` | `.metal` | large per-thread arrays (register spills), `mem_none` barriers, `discard_fragment`, `as_type`, shader logging, `double`, `precise::` math |

`.h` files are read as C++. The C rules cover both languages, so pure-C headers lose
nothing.

### Adding a language

```toml
[language]
name = "Go"
extensions = [".go"]              # suffixes, or whole file names like "Jenkinsfile"
line_comment = "//"
block_comment = ["/*", "*/"]
strings = ['"', "'", "`"]         # string delimiters (default: " and ')
multiline_strings = ["`"]         # delimiters whose strings may span lines
raw_strings = ["`"]               # delimiters whose strings have no \ escapes
decisions = ["if", "for", "case", "select", "&&", "||"]   # what adds a branch to complexity
self_params = []                  # receivers not counted as parameters, e.g. ["self"]
test_files = ["_test.go"]         # path fragments that mark test files

[language.functions]
pattern = '^func\s+(\([^)]*\)\s*)?(\w+)\s*[\[(]'   # matched against trimmed code lines
name_group = 2                    # the capture group holding the function name
body = "braces"                   # or "indent", for Python-like languages
```

Code is stripped of comments and string contents first, using the syntax you declare. Then
every language gets the same checks for free: complexity, function length, parameter count,
nesting, file length, duplicated code, debt notes, commented-out code, secrets and
`sift:ignore`. Function signatures that end in `;` before any `{` (declarations, calls) are
ignored, and so are control keywords like `if` and `for`.

### Adding rules

```toml
disable = ["js-console", "long-lines"]    # built-in or extension rule ids to switch off

[[rule]]
id = "no-legacy-fetch"
languages = ["javascript", "typescript"]  # names, "code" (every non-config language) or "*"
pattern = 'legacyFetch\('                 # regex; write patterns in '...' so \ is literal
needle = "legacyFetch"                    # optional: a fast substring prefilter
match = "code"           # code: comments and strings removed · raw: the whole line · lower: raw, lowercased
category = "debt"        # security | quality | smell | debt
severity = "medium"      # info | low | medium | high | critical
message = "legacyFetch is deprecated"
fix = "use api.get()"
cwe = ""                 # e.g. "CWE-89" for security rules
effort = 10              # minutes to fix, for the tech-debt estimate
unless = []              # skip lines containing any of these
also = []                # only lines that also contain one of these words
exclude = ''             # skip lines matching this regex
skip_tests = false       # don't report in test code
per_file = false         # report once per file, with a count
justified_by = ""        # skip when a comment on the line or the 3 above contains this, e.g. "SAFETY"
```

Regexes support classes, `\d \w \s`, groups, alternation, `^ $` and greedy and lazy
quantifiers. There are no lookarounds and no `\b`; write `(^|[^\w])` for a word start. See the
files in `extensions/` for complete examples.

## Scores

- **Category score:** 100 minus penalty points per 1,000 lines of code. A critical costs 25
  points, a high 10, a medium 4 and a low 1. Outside security the penalties count half.
  Security is also capped by its worst finding: any critical caps it at 40, any high at 65.
- **Overall:** 35% security, 25% quality, 20% smells and 20% debt. It is never more than 15
  points above the security score. Grades: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60, otherwise F.
- **Tech debt:** every finding carries a fix-time estimate. The debt ratio is total fix
  time ÷ (lines of code × 30 min), as in SQALE/SonarQube. Ratings: A ≤ 5%, B ≤ 10%,
  C ≤ 20%, D ≤ 50%, otherwise E.

## Options

`sift --help` lists every option. In short:

- **Output:** `--html` · `--json` · `--sarif` · `--agent` · `--all` · `--limit N` · `--min <sev>` · `--context N` · `--quiet` · `--brief` · `--show-secrets`
- **New findings only:** `--since <ref>` · `--staged` · `--baseline <file>` · `--save-baseline <file>` · `--no-baseline` · `--author <name>`
- **Git:** `--no-blame` · `--no-git` · `--scan-history` · `--history-commits N` · `--record`
- **Rules:** `--config <file>` · `--no-config` · `--ext <path>` · `--no-ext` · `--list` · `--fail-on <sev>` · `--max-complexity N` (10) · `--max-function-lines N` (50) · `--max-params N` (5) · `--max-file-lines N` (500)

Extension file names can be suffixes (`.go`), exact names (`Dockerfile`), name patterns
(`Dockerfile.*`) or path patterns (`.github/workflows/*.yml`).

## Suppressing

Put `sift:ignore` in a comment on the line, `sift:ignore-next-line` on the line before, or
`sift:ignore-file` anywhere in the file.

## Layout

| File | Role |
|---|---|
| `src/main.auk` | CLI, orchestration, exit codes |
| `src/lib.auk` | the library API: `scan`, `check`, `settings`, `json`, `sarif` |
| `src/scan.auk` | the analysis shared by the CLI and the library |
| `src/bundled.auk` | the built-in extensions (generated from `extensions/`) |
| `src/walk.auk` | file discovery, language detection, test-code detection |
| `src/scrub.auk` | separates code, comments and strings per language |
| `src/funcs.auk` | function extraction and metrics (complexity, length, params, nesting) |
| `src/rules.auk` | the built-in pattern rules (security, smells, debt) |
| `src/ext.auk` | loads extension files: languages, rules, disabled rules |
| `extensions/` | bundled extensions (Go, Java, C, C++, Metal) |
| `src/checks.auk` | structural checks: function limits, file checks, duplication, suppression |
| `src/score.auk` | scores, grades, debt estimate, hotspots |
| `src/report.auk`, `src/htmlreport.auk` | terminal and HTML output |
| `src/blame.auk` | git blame for flagged lines: commit, author, date, message |
| `src/config.auk`, `src/glob.auk` | `.sift.toml` and its path patterns |
| `src/vcs.auk` | `--since`/`--staged` diffs and change hotspots from git |
| `src/baseline.auk`, `src/history.auk` | baselines and the score trend |
| `src/secrets.auk` | entropy-based secrets and the git history scan |
| `src/sarif.auk` | SARIF output |
| `src/init.auk` | `sift init ci`, `hook` and `config` |
| `src/export.auk` | the JSON report: stable ids, fixes, CWEs, context, secret masking |

Run the tests with `auk test`.

## Limits

These are heuristics, not a full parser or data-flow analysis. Security rules flag risky
*patterns*: they can't tell whether input really reaches a dangerous call. Sift doesn't check
dependencies against CVE databases. Pair it with `npm audit`, `pip-audit` or OSV-Scanner for
that.
