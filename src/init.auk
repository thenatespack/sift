/// `sift init ci | hook | config`: writes a GitHub Actions workflow, a git pre-commit hook or
/// a .sift.toml. Never overwrites a file unless --force is given.

pub let USAGE = """
usage: sift init <what> [path] [--force]

  ci       .github/workflows/sift.yml: scans pull requests (new findings only), comments
           a summary on the pull request, uploads SARIF to GitHub code scanning and the
           HTML dashboard as a build artifact
  hook     a git pre-commit hook that blocks commits adding high or critical findings
  config   .sift.toml with every setting, commented

path is the project folder (default: .). --force replaces an existing file.
"""

let WORKFLOW = r"""# Sift: code quality, smells, tech debt and security.
# Pull requests: only findings on changed lines are reported, and high or critical ones fail
# the check. Pushes to the default branch: a full scan.
name: Sift

on:
  pull_request:
  push:
    branches: [main, master]

permissions:
  contents: read
  security-events: write   # upload SARIF to code scanning (needs GitHub Advanced Security on private repos)
  pull-requests: write     # post the summary as a pull request comment

jobs:
  sift:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0   # full history: blame, change hotspots and --since need it

      - name: Install sift
        run: |
          # Sift is built with the Auk toolchain. Replace this with however your team gets
          # sift onto a runner: build it from your copy of its source with ./install.sh, or
          # download a prebuilt binary you publish. It must end up on PATH.
          echo "Edit the 'Install sift' step in .github/workflows/sift.yml" >&2
          exit 1

      - name: Scan
        env:
          EVENT: ${{ github.event_name }}
          BASE_REF: ${{ github.base_ref }}
        run: |
          if [ "$EVENT" = "pull_request" ]; then
            sift . --since "origin/$BASE_REF" --sarif sift.sarif --html sift.html --markdown sift.md --fail-on high
          else
            sift . --sarif sift.sarif --html sift.html --markdown sift.md
          fi

      - name: Summary
        if: always() && hashFiles('sift.md') != ''
        run: cat sift.md >> "$GITHUB_STEP_SUMMARY"

      - name: Comment on the pull request
        # One comment per pull request, updated on every push. Pull requests from forks get a
        # read-only token, so this step is allowed to fail there (the job summary still works).
        if: always() && github.event_name == 'pull_request' && hashFiles('sift.md') != ''
        continue-on-error: true
        env:
          GH_TOKEN: ${{ github.token }}
          PR: ${{ github.event.pull_request.number }}
        run: |
          id=$(gh api "repos/$GITHUB_REPOSITORY/issues/$PR/comments" --paginate \
            --jq '.[] | select(.body | startswith("<!-- sift-report -->")) | .id' | head -n 1)
          if [ -n "$id" ]; then
            gh api -X PATCH "repos/$GITHUB_REPOSITORY/issues/comments/$id" -F body=@sift.md >/dev/null
          else
            gh pr comment "$PR" --body-file sift.md
          fi

      - name: Upload to code scanning
        if: always() && hashFiles('sift.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: sift.sarif
          category: sift

      - name: Upload dashboard
        if: always() && hashFiles('sift.html') != ''
        uses: actions/upload-artifact@v4
        with:
          name: sift-report
          path: sift.html
"""

let HOOK = r"""#!/bin/sh
# Sift pre-commit hook: blocks a commit that adds high or critical findings on the lines it
# changes. Skip it once with: git commit --no-verify
command -v sift >/dev/null 2>&1 || { echo "sift: not installed; skipping the check" >&2; exit 0; }
cd "$(git rev-parse --show-toplevel)" || exit 0
exec sift . --staged --min high --fail-on high --no-blame --brief
"""

fn write_new(path: str, text: str, force: bool): ()! uses fs {
  if fs.exists(path) && !force {
    return fail("{path} already exists; add --force to replace it")
  }
  fs.write(path, text)?
}

/// Creates a folder and its parents.
pub fn mkdirs(dir: str): ()! uses fs {
  var acc = if dir.starts_with("/") { "" } else { "." }
  for seg in dir.split("/").filter(x => x != "") {
    acc = "{acc}/{seg}"
    if !fs.is_dir(acc) { fs.mkdir(acc)? }
  }
}

/// Runs `sift init ...` (args after "init"). `abs_of` turns a path into an absolute one.
pub fn run(args: [str], abs_of: (str) => str): int! uses fs, proc {
  let force = args.contains("--force")
  let rest = args.filter(a => a != "--force")
  let what = rest.get(0) else {
    print(USAGE)
    return 2
  }
  let root = abs_of(rest.get(1) else ".")
  if !fs.is_dir(root) { return fail("no such folder: {root}") }
  let top = blame.repo_root(root)
  match what {
    "ci" => {
      let base = top else root
      if top is none {
        eprint("sift: {root} isn't in a git repository; writing the workflow anyway")
      }
      mkdirs("{base}/.github/workflows")?
      let path = "{base}/.github/workflows/sift.yml"
      write_new(path, WORKFLOW, force)?
      print("Wrote {path}")
      print("Next: edit its 'Install sift' step so the runner can get sift, then commit it.")
      0
    }
    "hook" => {
      let t = top else { return fail("{root} isn't in a git repository") }
      let hooks = (proc.run("git", [
        "-C",
        t,
        "rev-parse",
        "--git-path",
        "hooks",
      ]) else ".git/hooks").trim()
      let dir = if hooks.starts_with("/") { hooks } else { "{t}/{hooks}" }
      mkdirs(dir)?
      let path = "{dir}/pre-commit"
      write_new(path, HOOK, force)?
      proc.run("chmod", ["+x", path]) else { return fail("couldn't make {path} executable") }
      print("Wrote {path}")
      print("Commits that add high or critical findings are now blocked; skip once with git commit --no-verify.")
      0
    }
    "config" => {
      let path = "{root}/{config.NAME}"
      write_new(path, config.TEMPLATE, force)?
      print("Wrote {path}")
      0
    }
    _ => {
      eprint("sift init: unknown target `{what}`")
      print(USAGE)
      2
    }
  }
}
