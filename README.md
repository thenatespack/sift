# Sift

One pass over a codebase for **code quality, code smells, tech debt and security
vulnerabilities**, written in Auk. Reads Python, JavaScript, TypeScript, Rust and Auk out of the box, plus Go,
Java, C, C++, C#, Kotlin, Ruby, PHP, Elixir, Metal, Swift, shell scripts, Dockerfiles, Terraform,
Kubernetes manifests and GitHub Actions workflows through bundled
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
sift . --markdown sift.md         # a summary for pull request comments and CI job summaries
sift explain py-sql-format        # what a rule means, why it matters, before and after
sift watch                        # rescan on every save and show what changed
sift fix                          # preview safe automatic fixes; sift fix --write applies them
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

- **Security**: Secrets (AWS, GitHub, Slack, Stripe, Google keys, private keys, JWTs, credentials in URLs, hard-coded passwords, `.env` values) · injection (`eval`/`exec`, shell commands, SQL built from strings) · unsafe deserialization (`pickle`, `yaml.load`) · TLS verification off · weak hashes (MD5/SHA-1) · predictable randomness for tokens · XSS sinks (`innerHTML`, `document.write`, `dangerouslySetInnerHTML`) · tokens in `localStorage` · plain-HTTP URLs · Auk FFI bindings and shell calls · Rust `unsafe` without a `// SAFETY:` comment, `transmute`, `static mut`, TLS checks off, `format!`-built SQL
- **Quality**: Cyclomatic complexity, function length, parameter count, file length, duplicated blocks across files · tests that can't fail · complex functions no test runs (see [Tests and coverage](#tests-and-coverage))
- **Code smells**: Deep nesting · bare/empty `except`/`catch` · mutable default args · wildcard imports · globals · `==` vs `===` · `var` · `any` · leftover `console.log`/`debugger`/`peek` · Auk `!` unwraps · Rust `unwrap()`, `panic!`, `dbg!`, `mem::forget` · mixed indentation · long lines
- **Tech debt**: `TODO`/`FIXME`/`HACK`/`XXX`/`BUG` notes · commented-out code · checker suppressions (`@ts-ignore`, `eslint-disable`, `# type: ignore`, `noqa`) · Rust `#[allow(..)]` · unfilled Auk `??` holes and Rust `todo!`/`unimplemented!` · dead code (private functions nothing uses) · `sift:ignore` comments that hide nothing

Comments and string contents are stripped before keyword checks (Rust raw strings and lifetimes included), so `"eval("` in a string or
a comment doesn't fire, and code examples in doc comments don't count as commented-out code. String interpolations (`"{expr}"`, `` `${expr}` ``) count as code.
Injection findings (shell commands, SQL, `eval`, XSS, deserialization) get a light data-flow
check in the enclosing function. When a parameter or request input reaches the call, the
message says so (`` `cmd` is a parameter ``). When only literals and UPPER_CASE constants
reach it, the finding drops to low (`only constants reach it here`). Anything else keeps its
severity.

**Dead code** is a function that can only be called from its own file or module and isn't
mentioned anywhere in the scanned files, by each language's own rules: Python `_name`,
JavaScript/TypeScript functions not exported, Auk `fn` without `pub`, Rust free `fn` without
`pub`, Go lowercase free functions, `private` methods in Java, C#, Kotlin, Swift and PHP,
C/C++ `static` functions and Elixir `defp`. A name used anywhere else, even in a string or a
comment, counts as used, so callbacks by name aren't flagged.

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

**Markdown** (`--markdown <file>`, `-` for stdout) is a short report for a pull request comment or
a CI job summary. It has the grade, what the findings were narrowed to (`--since`, the baseline
with its known and fixed counts, `--author`), and whether `--fail-on` failed. A table lists
each finding with its fix and a link to the line on GitHub, GitLab, Bitbucket or Codeberg, and
each rule's documentation is folded underneath. The first line is `<!-- sift-report -->`, so
a bot can find and update its earlier comment. When the file is `$GITHUB_STEP_SUMMARY`, Sift
appends to it. `sift init ci` writes the job summary and posts one comment per pull request,
updated on each push. Pull requests from forks get a read-only token, so they get only the job
summary.

**SARIF** (`--sarif <file>`) is the standard format for code scanning: GitHub shows findings as
pull request annotations, and VS Code's SARIF viewer shows them inline. Each result carries
its rule, CWE, severity, location (from the repository's top) and Sift's stable id as a
fingerprint. Each rule carries its documentation as `help`, so GitHub shows the explanation
and the before-and-after example next to the alert.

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
require_reason = false             # sift:ignore comments must say why after `--`
cache = true                       # reuse unchanged files' results (.sift/cache)
coverage = ["coverage/lcov.info"]  # coverage reports (default: look in the usual places)
min_coverage = 80                  # fail below this line coverage (0: off)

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

### Settings for some folders

`[[override]]` blocks change settings for the files their `paths` match (patterns like
`ignore`, from the config's folder). Each can set `limits`, `disable`, `enable` (switch a rule
back on there) and `severity`; blocks apply in order, so a later one wins.

```toml
[[override]]
paths = ["tests/", "**/*_test.go"]
disable = ["long-function", "duplicate-code"]

[override.limits]
function_lines = 150
complexity = 20

[[override]]
paths = ["migrations/", "scripts/"]
limits = { file_lines = 2000 }
severity = { "py-exec" = "low" }
```

Changing an override reanalyzes only the files it applies to; the cache keeps the rest.

**Generated files** (a `Code generated ... DO NOT EDIT.`, `@generated` or `auto-generated`
header in the first lines) get only security findings: nobody edits them by hand, so their
length, duplication and style aren't anyone's to fix.

## Tests and coverage

Sift doesn't run your tests. It checks what they assert, and reads the coverage report your
test runner already writes.

**Tests that can't fail.** In test code, Sift finds each test (`def test_*`, `func Test*`,
`#[test]`, `@Test`, `[Fact]`, `it(...)`/`test(...)`, `test "..." do`, Auk `test "..."`) and
reports:

- `test-no-assert`: the test runs code but checks nothing, so it passes whatever the code
  returns. Assertions, `expect(...)`, `t.Error`/`t.Fatal`, `pytest.raises`, `should_panic` and
  helpers in the same file that assert all count.
- `test-tautology`: an assertion that's always true: `assert True`, `expect(true).toBe(true)`,
  `assertEquals(x, x)`, `assert total == total`.
- `test-weak-assert`: every assertion only checks that a result exists (`is not None`,
  `toBeDefined()`, `assertNotNull`, a bare `assert result`), not that it's right.
- `test-swallows-failures`: an empty `except`/`catch`/`rescue` inside a test, which catches
  the failing assertion and passes.
- `test-skipped`: `@skip`, `it.skip`, `xit`, `#[ignore]`, `@Disabled`, a `t.Skip()` at the top
  of the test. Conditional skips (`@pytest.mark.skipif`, `if testing.Short() { t.Skip() }`,
  per-OS skips) are normal and not reported.
- `test-nondeterministic`: an assertion on the current time or a random value
  (`assert token.expires > time.time()`), unless the file freezes the clock or seeds the
  generator.
- `test-real-network`: a test that calls a real external server (`requests.get("https://…")`),
  unless the file uses an HTTP mocking library or the URL is local.
- `test-mocks-subject`: a test that mocks a function with a fixed result and then asserts on
  calling that same function: it tests the mock.
- `test-snapshot-only`: the only checks are snapshot matches (`toMatchSnapshot()`,
  `assert_snapshot!`).
- `test-duplicate`: two tests in a file with the same body.

A Go test that passes its `t` to a helper (`run(t, testFoo)`), and a test whose comment says
it only checks the code doesn't panic or throw, count as checking something.

**Code coverage.** Point Sift at a report, or let it find one in the usual places:

```sh
go test -coverprofile=coverage.out ./...          # Go
npx vitest run --coverage --coverage.reporter=lcov # JS/TS: coverage/lcov.info (Jest likewise)
node --test --experimental-test-coverage --test-reporter=lcov --test-reporter-destination=coverage/lcov.info 'test/**/*.test.js'
coverage run -m pytest && coverage xml             # Python: coverage.xml
cargo llvm-cov --lcov --output-path lcov.info      # Rust
mix test --cover                                   # Elixir, with excoveralls' lcov output
sift .                                             # or: sift . --coverage path/to/report
```

LCOV, Cobertura XML, Go cover profiles and JaCoCo XML are read. Report paths are matched to
the scanned files by their trailing path segments, so CI checkout paths and Go import paths
work. The scorecard gains two lines:

```
  Tests      42 tests in 9 files (1 skipped) · 64% of functions named in tests
  Coverage   78.3% of 1,204 lines · changed lines 50.0% (4/8)  (coverage/lcov.info)
```

and a complex function (complexity 5 or more) whose body no test runs is an
`uncovered-function` finding. With `--since`/`--staged`, Sift also reports the coverage of the
changed lines. `--min-coverage 80` fails the run (exit 1) below 80%: of the changed lines when
there's a diff, otherwise of the whole project.

**Without a report**, Sift estimates reach from names: the share of functions that test code
mentions, and an `untested-function` finding for a complex public function no test names
(private helpers are tested through their callers). That's a hint, not coverage; a report
replaces it.

**Riskiest code.** Functions are ranked by complexity × the share of their body the tests
don't run × (1 + commits to their file in the last `churn_months`). The top five are in the
terminal report, fifteen in the JSON (`summary.tests.risky`) and HTML report:

```
Riskiest code  (complexity × share not run by tests × recent commits)
     84  src/billing.py:40 apply_discount  complexity 14 · 0% covered · 5 commits
```

**Stale reports.** A coverage report older than the code misleads, so Sift says when scanned
code files changed after the report was written, or when the report names lines past the end
of a file: "The report is older than 3 changed files: regenerate it".

**Mutation testing.** Coverage shows which lines run, not whether anything checks them. A
mutation tool changes the code in small ways (`+` to `-`, a condition to its opposite) and
runs the tests each time; a change no test notices survives. Sift reads Stryker's JSON
(`reports/mutation/mutation.json`; JavaScript, TypeScript, C#, Scala), PIT's `mutations.xml`
(Java, Kotlin) and cargo-mutants' `outcomes.json` (Rust), or `--mutation <file>`. It reports the
mutation score and a `test-surviving-mutant` finding for each line with a surviving change:

```
  Mutation   72.0% of 25 changes caught by the tests · 7 survived  (reports/mutation/mutation.json)
```

The JSON report has these under `summary.tests`; the Markdown and HTML reports show them too.
Coverage reports go stale, so regenerate yours before scanning. Running a line isn't checking
it either, which is what the test checks are for.

## Watch mode

`sift watch [path]` scans, then rescans whenever a file Sift reads changes, and prints only
what changed: new findings (`+`), fixed ones (`-`) and the score.

```
Sift watch · shop · 212 files · 640 ms · Ctrl-C to stop
  Score B 84 · 37 findings at or above info

14:02:31 · 48 ms · score B 82 (-2) · +1 new · -0 fixed · 38 total
+ HIGH     src/orders.py:88  SQL built with string formatting; use parameterized queries [py-sql-format]
```

Rescans reuse the cache, so only the changed files are analyzed again. Editing `.sift.toml`
reloads the settings. It takes the usual options (`--min`, `--config`, `--jobs` …).

## Fixing automatically

`sift fix` prints a diff of the findings it can fix safely; `sift fix --write` applies it, and
`--rule <id,...>` limits it to some rules. Each fix changes one line, and only when the line
looks exactly as expected; anything less clear-cut is left alone.

| Rule | Fix |
|---|---|
| `js-debugger`, `js-console`, `py-breakpoint`, `rs-dbg`, `ex-iex-pry` | remove the statement when it's alone on its line |
| `py-yaml-load` | `yaml.load(f)` / `yaml.load(f, Loader=...)` → `yaml.safe_load(f)` |
| `py-bare-except` | `except:` → `except Exception:` |
| `js-loose-eq` | `typeof x == "string"` → `===` (only `typeof` comparisons, where it means the same) |
| `py-tls-off` | `verify=False` → `verify=True` |
| `unused-suppression` | remove the `sift:ignore` comment |

Changes that could alter behaviour (`var` → `let`, a different hash function) aren't
automatic.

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

Every report records when the scan ran (UTC) and the commit it describes: hash, branch, and
whether tracked files had uncommitted changes (`dirty`), in which case the scan doesn't match
the commit exactly. In CI's detached checkouts the branch comes from `GITHUB_HEAD_REF`,
`GITHUB_REF_NAME` or `CI_COMMIT_REF_NAME`. The terminal, HTML and Markdown reports show it
under the title; SARIF has it as `invocations[].startTimeUtc` and `versionControlProvenance`.

```json
{
  "schema": "sift-report/1",
  "tool": "sift", "version": "0.2.0", "root": "my-app", "root_path": "/Users/me/code/my-app",
  "filters": { "min_severity": "low", "limit": 100, "context": 3 },
  "summary": { "overall": 72, "grade": "C", "loc": 4210, "files": 31, "functions": 240,
               "cats": [{ "key": "security", "score": 65, "grade": "D", "count": 3, ... }],
               "scan": { "time": "2026-12-08T18:50:12Z", "commit": "63db0acd33fd…", "short_commit": "63db0acd",
                         "branch": "main", "dirty": false },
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

1. The **built-in extensions**: the files in `extensions/` (Go, Java, C, C++, C#, Kotlin,
   Ruby, PHP, Elixir, Metal, Swift, Shell, Dockerfile, Terraform, Kubernetes, GitHub Actions), compiled into sift by `scripts/bundle_extensions.py`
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

- **Go** (`go.toml`; `.go`): shell exec, `fmt.Sprintf` SQL, `InsecureSkipVerify`, MD5/SHA-1, `math/rand` secrets, `unsafe`, discarded errors, `panic`, `nolint`
- **Java** (`java.toml`; `.java`): SQL concatenation, `Runtime.exec`, `ObjectInputStream`, weak hashes, `Random` secrets, hostname verification off, empty catch, `printStackTrace`, `System.out`
- **C** (`c.toml`; `.c`): `gets`, `strcpy`/`strcat`, `sprintf`, `scanf %s`, variable format strings, `strncpy`, `alloca`, `system`/`popen`, shell `exec`, `rand` secrets, MD5/SHA-1, TLS verify off, `tmpnam`/`mktemp`, `atoi`, `strtok`, warning suppressions. These also apply to C++
- **C++** (`cpp.toml`; `.cpp .cc .cxx .hpp .hh .h …`): `delete`, `new`, `shared_ptr(new …)`, `reinterpret_cast`, `const_cast`, `using namespace std`, empty catch, pointer and length pairs
- **Swift** (`swift.toml`; `.swift`): `try!`, force unwraps and casts, `fatalError`, `unsafeBitCast`, unsafe pointers, MD5/SHA-1, trusting server certificates unchecked, secrets in `UserDefaults`, interpolated SQL and JavaScript, `print`/`NSLog`, empty catch, SwiftLint suppressions
- **Shell** (`shell.toml`; `.sh .bash .zsh .ksh`): `curl … | sh`, TLS checks off, `chmod 777`, `eval`, `rm -rf "$VAR/"*` without `${VAR:?}`, fixed `/tmp` names, backticks. The download, TLS, chmod and rm rules also check Dockerfiles and workflows
- **Dockerfile** (`dockerfile.toml`; `Dockerfile`, `Containerfile`, `*.dockerfile`): `:latest` base images, `ADD` from URLs, secrets in `ENV`/`ARG`, `USER root`, `sudo`, package upgrades
- **GitHub Actions** (`github-actions.toml`; `.github/workflows/*.yml`, `action.yml`): script injection from `${{ github.event… }}`, third-party actions not pinned to a SHA, `pull_request_target`, `permissions: write-all`, `secrets: inherit`, `::set-env`
- **Ruby** (`ruby.toml`; `.rb .rake .gemspec`, `Rakefile`, `Gemfile`): `eval`/`instance_eval` of strings, `send` with request input, interpolated shell commands (`system`, backticks, `%x`, `IO.popen`, `Open3`), interpolated SQL in `where`/`find_by_sql`/`execute`, `Marshal.load`, `YAML.load`, `VERIFY_NONE`, MD5/SHA-1, `rand` secrets, `html_safe`/`raw`, `binding.pry`/`byebug`, `puts`, `rescue Exception`, empty `rescue`/`rescue nil`, `rubocop:disable`
- **PHP** (`php.toml`; `.php .phtml`): `eval`, `system`/`exec`/`shell_exec`/`passthru`/`popen` and backticks with variables, SQL built with `.` or `"$var"`, `unserialize`, `include`/`require` of a variable, MD5/SHA-1 passwords, `rand`/`mt_rand`/`uniqid` secrets, cURL/Guzzle TLS checks off, echoing `$_GET`/`$_POST`, `extract($_POST)`, `var_dump`/`print_r`/`dd`, `@` error suppression, empty catch
- **Elixir** (`elixir.toml`; `.ex .exs`): `Code.eval_string`/`EEx.eval_string`, shell commands (`System.shell`, `:os.cmd`, `System.cmd("sh", ...)`), interpolated SQL in `Repo.query`/`fragment`, `:erlang.binary_to_term` without `:safe`, `String.to_atom` on input, `raw/1` in Phoenix, `verify: :verify_none`, MD5/SHA-1, `:rand` secrets, `IO.inspect`/`dbg`, `IEx.pry`, bare `credo:disable`
- **C#** (`csharp.toml`; `.cs`): SQL concatenation and interpolation (`SqlCommand`, `CommandText`, `FromSqlRaw`), `Process.Start` with cmd/sh/PowerShell, `BinaryFormatter` and `TypeNameHandling`, MD5/SHA-1, `System.Random` secrets, certificate validation callbacks returning true, empty catch, `catch (Exception)`, `Console.WriteLine`, `#pragma warning disable`/`SuppressMessage`
- **Kotlin** (`kotlin.toml`; `.kt .kts`): `Runtime.exec` and shell `ProcessBuilder`, SQL templates in `rawQuery`/`execSQL`/`createQuery`, `!!`, MD5/SHA-1, `Random` secrets, trust-all `TrustManager`/`HostnameVerifier`, empty catch, `println`, `@Suppress`, `TODO()`
- **Terraform** (`terraform.toml`; `.tf .tfvars`): ingress from `0.0.0.0/0`, public S3/GCS buckets, encryption off, `publicly_accessible = true`, hard-coded credentials, `*` IAM actions and resources, logging off, git module sources without `?ref=`. Secrets are still checked in these files
- **Kubernetes** (`kubernetes.toml`; rules for YAML and JSON config files, no language of its own): `privileged`, `allowPrivilegeEscalation`, `hostNetwork`/`hostPID`/`hostIPC`, `runAsUser: 0`, `:latest` or untagged images, `hostPath` volumes, `SYS_ADMIN`/`ALL` capabilities. These also check docker-compose files and Helm templates
- **Metal** (`metal.toml`; `.metal`): large per-thread arrays (register spills), `mem_none` barriers, `discard_fragment`, `as_type`, shader logging, `double`, `precise::` math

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
explain = "Why it matters, and when it's a false positive."   # for `sift explain`
bad = "legacyFetch('/api/users')"   # an example that fires
good = "api.get('/api/users')"      # the same code fixed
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

`sift --help` lists every option and `sift --version` prints the version. In short:

- **Output:** `--html` · `--json` · `--sarif` · `--markdown` · `--agent` · `--all` · `--limit N` · `--min <sev>` · `--context N` · `--quiet` · `--brief` · `--show-secrets`
- **New findings only:** `--since <ref>` · `--staged` · `--baseline <file>` · `--save-baseline <file>` · `--no-baseline` · `--author <name>`
- **Git:** `--no-blame` · `--no-git` · `--scan-history` · `--history-commits N` · `--record`
- **Speed:** `--no-cache` · `--jobs N`
- **Tests and coverage:** `--coverage <file>` (repeatable) · `--no-coverage` · `--min-coverage <pct>` · `--mutation <file>` · `--no-mutation`
- **Commands:** `sift watch [path]` · `sift fix [path] [--write] [--rule <id,...>]` · `sift explain <rule>` · `sift init <ci|hook|config>`

Paths in reports are relative to the folder you run Sift from, or, when the scanned folder is
somewhere else, relative to it (never absolute).
- **Rules:** `--config <file>` · `--no-config` · `--ext <path>` · `--no-ext` · `--list` · `--fail-on <sev>` · `--max-complexity N` (10) · `--max-function-lines N` (50) · `--max-params N` (5) · `--max-file-lines N` (500)

Extension file names can be suffixes (`.go`), exact names (`Dockerfile`), name patterns
(`Dockerfile.*`) or path patterns (`.github/workflows/*.yml`). A name pattern with capitals
matches case-sensitively, so `Dockerfile.*` doesn't claim `dockerfile.toml`.

## Suppressing

Put `sift:ignore` in a comment on the line, `sift:ignore-next-line` on the line before, or
`sift:ignore-file` anywhere in the file. Name the rules it hides, and say why after `--`:

```python
value = eval(expr)  # sift:ignore py-eval -- expr comes from our own config file
# sift:ignore-next-line secret-*, insecure-http -- test fixture, not a real key
```

- Without rule ids, the comment hides every rule. Without `--`, words that aren't rule ids
  count as the reason (`# sift:ignore legacy code`). A prefix ending in `*` covers a family
  of rules (`secret-*`).
- The directive must start its comment, so a comment that merely mentions sift:ignore in a
  sentence doesn't count.
- A comment that hides nothing is reported as `unused-suppression`, so stale ones get cleaned
  up. One naming a rule that doesn't exist is reported as `unknown-suppression`, with the
  closest ids suggested by `sift explain`.
- `require_reason = true` in `.sift.toml` reports any suppression without a reason
  (`suppression-no-reason`).
- The JSON report lists every suppression with its rules, its reason and how many findings it
  hid (`suppressions`), for audits.

## Explaining rules

`sift explain <rule>` shows what a rule looks for and why it matters, when it's a false
positive, the fix, and an example before and after. It covers built-in rules, checks and
extension rules (give a path to include a project's own: `sift explain my-rule path/to/project`).
A mistyped id gets suggestions. The same text goes into SARIF `help`, the Markdown report and
the JSON report's `rules` object (for the rules behind the listed findings). Extension rules
document themselves with `explain`, `bad` and `good` (see [Adding rules](#adding-rules)).

## Speed

Files are read and analyzed in parallel, one task per CPU by default (`--jobs N` or `-j N`
to choose; `-j 1` is serial). Results are the same at any job count. On 1,600 files and
508,000 lines of Go and JavaScript on a 10-core Mac, a first scan takes 4.7 seconds instead of 12.9;
the cross-file checks (duplicates, dead code, suppressions, coverage) still run on one core.

Each file's own results (pattern rules, metrics, function list) are cached in
`.sift/cache/` under the scanned folder. They are reused while the file's text, Sift's
version, the rules, the languages and the limits stay the same. The cross-file checks
(duplicates, dead code, suppressions) and everything from git always run again. On 370,000
lines, a cached run takes about half a second instead of four. The folder has its own
`.gitignore`. `--no-cache` or `cache = false` turns the cache off, and deleting the folder is
always safe. Library scans don't cache.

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
| `extensions/` | the bundled extensions |
| `src/checks.auk` | structural checks: function limits, file checks, duplication |
| `src/ignores.auk` | `sift:ignore` comments: parsing, applying, unused and unknown ones |
| `src/taint.auk` | the data-flow check that re-grades injection findings |
| `src/deadcode.auk` | private functions nothing uses |
| `src/testcheck.auk` | finds tests and the ones that can't fail |
| `src/coverage.auk` | coverage reports (LCOV, Cobertura, Go, JaCoCo), test reach and risk |
| `src/mutation.auk` | mutation testing reports (Stryker, PIT, cargo-mutants) |
| `src/fix.auk` | `sift fix`: the safe automatic fixes and their diff |
| `src/explain.auk`, `src/docs.auk` | `sift explain` and the documentation of every built-in rule |
| `src/mdreport.auk` | the Markdown report |
| `src/cache.auk` | the per-file result cache |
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
*patterns*. The data-flow check looks only inside one function, follows only straight-line
assignments and doesn't track aliasing, so it can't prove whether input really reaches a
dangerous call. It only lowers a finding when nothing but constants reach the call. Sift doesn't check
dependencies against CVE databases. Pair it with `npm audit`, `pip-audit` or OSV-Scanner for
that.

## License

MIT. See [LICENSE](LICENSE).
