/// `sift explain <rule>`: why each built-in rule matters, with an example that fires and the
/// same code fixed. Extension rules carry their own (`explain`, `bad`, `good` in TOML).

// The examples are meant to fire, and one big match is the natural shape for this table.
// sift:ignore-file secret-*, long-file, long-function, complexity, long-lines, duplicate-code -- rule examples for `sift explain`

pub struct Doc {
  text: str,  // why it matters, and when it's a false positive
  bad: str,   // code that fires
  good: str,  // the same code fixed
}

/// The documentation for a built-in rule or check, or none.
pub fn builtin(id: str): Doc? = match id {
  // ---- Secrets ----
  "secret-aws-key" => some(Doc {
    text: "An AWS access key ID (AKIA..., ASIA...) is in the source, and its secret key is usually a line or two away. Anyone who can read the repository, a fork, a CI log or a leaked archive can call AWS as that user, and scrapers find keys pushed to public hosts within minutes. AWS's documented sample keys are the usual false positive; a real key must be deactivated in IAM, not just deleted from the file.",
    // Split so secret scanners don't take the example for a real key.
    bad: "aws_access_key_id = \"AKI" + "AQ4N7ZP2LX9WTB3KD\"\n",
    good: r"""
      aws_access_key_id = os.environ["AWS_ACCESS_KEY_ID"]
      """,
  })
  "secret-private-key" => some(Doc {
    text: "A PEM private key (RSA, EC, OpenSSH, PKCS#8) is committed. Whoever holds it can impersonate the server or user it belongs to, sign releases, or decrypt captured traffic, and every clone keeps a copy. Keys generated only for unit tests are acceptable if they never protect anything real; keep those under a test folder.",
    // Split so secret scanners don't take the example for a real key.
    bad: "const key = `---" + "--BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\n-----END RSA PRIVATE KEY-----`;\n",
    good: r"""
      const key = fs.readFileSync(process.env.SIGNING_KEY_PATH, "utf8");
      """,
  })
  "secret-github-token" => some(Doc {
    text: "A GitHub token (ghp_, gho_, ghu_, ghs_, ghr_) is in the source. It acts with the permissions of the account or app that issued it, which often means pushing code or reading private repositories. GitHub revokes some tokens it finds in public pushes, but not in private repositories or other hosts, so revoke it yourself.",
    // Split so secret scanners don't take the example for a real key.
    bad: "GITHUB_TOKEN = \"ghp" + "_R8x2Kq7LmZ4vN9pW3sT6yB1cH5dF0gJaE2uQ\"\n",
    good: r"""
      GITHUB_TOKEN = os.environ["GITHUB_TOKEN"]
      """,
  })
  "secret-slack-token" => some(Doc {
    text: "A Slack bot, user or app token (xoxb-, xoxp-, ...) is in the source. With it anyone can read channels and post messages as your bot or user, which makes convincing phishing easy. Revoke it in the Slack app settings and issue a new one.",
    // Split so secret scanners (GitHub push protection) don't take the example for a token.
    bad: "client = WebClient(token=\"xox" + "b-2841937465-Qm8Zr2LkP0vXw7Nd\")\n",
    good: r"""
      client = WebClient(token=os.environ["SLACK_BOT_TOKEN"])
      """,
  })
  "secret-stripe-key" => some(Doc {
    text: "A Stripe live secret or restricted key (sk_live_, rk_live_) is in the source. It can create charges, issue refunds and read customer data on the real account. Test-mode keys (sk_test_) are not flagged; a live key must be rolled in the Stripe dashboard.",
    // Split so secret scanners don't take the example for a real key.
    bad: "stripe.api_key = \"sk_" + "live_51H8xK2LmQ9vT4nR7pW3sZ6y\"\n",
    good: r"""
      stripe.api_key = os.environ["STRIPE_SECRET_KEY"]
      """,
  })
  "secret-google-key" => some(Doc {
    text: "A Google API key (AIza...) is in the source. Unrestricted keys can be used by anyone to run up quota and billing on your project, or to reach whatever APIs the key allows. Browser keys for Maps or Firebase are meant to be public, and are fine if they are restricted by HTTP referrer and API in the Cloud console.",
    // Split so secret scanners don't take the example for a real key.
    bad: "const MAPS_KEY = \"AIz" + "aSyD4kq9X2mZ7vB1nC8pL3wR6tY0uH5jE2fG\";\n",
    good: r"""
      const MAPS_KEY = process.env.MAPS_API_KEY;
      """,
  })
  "secret-jwt" => some(Doc {
    text: "A complete JSON Web Token is in the source. Until it expires (and many are issued without an expiry) it authenticates whoever presents it, as the user it was issued to. Tokens in test fixtures signed with a throwaway key are harmless; a token copied from a real session should be invalidated.",
    // Split so secret scanners don't take the example for a real key.
    bad: "headers = {{\"Authorization\": \"Bearer eyJ" + "hbGciOiJIUzI1NiJ9.eyJ" + "zdWIiOiI0MjEifQ.Hk2v9QzXo4L7bWm3nRt8\"}}\n",
    good: r"""
      headers = {"Authorization": f"Bearer {session.access_token()}"}
      """,
  })
  "secret-url-credentials" => some(Doc {
    text: "A URL carries a username and password (scheme://user:password@host). Connection strings get logged, printed in error messages and copied into tickets, so the password spreads well beyond the repository. Obvious placeholders such as user:pass@ or values with example in them are ignored.",
    bad: r"""
      DATABASE_URL = "postgres://app:Kd93hQz7v@db.internal:5432/orders"
      """,
    good: r"""
      DATABASE_URL = os.environ["DATABASE_URL"]
      """,
  })
  "secret-hardcoded" => some(Doc {
    text: "A string literal is assigned to a name like password, secret, api_key or access_token. Hard-coded credentials end up in every clone, build artifact and backup, and can't be rotated without a code change. Placeholders (changeme, your_..., <...>, example values) and test code are skipped; if the value isn't really a secret, rename the variable or suppress it with a reason.",
    bad: r"""
      DB_PASSWORD = "Tr0ub4dor&3x"
      """,
    good: r"""
      DB_PASSWORD = os.environ["DB_PASSWORD"]
      """,
  })
  "secret-env-file" => some(Doc {
    text: "A config file such as .env assigns a value to a key named like a password, secret, token or API key. These files are meant to stay on one machine; committed, they hand production credentials to everyone with repository access. Commit an .env.example with empty or placeholder values and keep the real file in .gitignore.",
    bad: r"""
      DB_PASSWORD=Kd93hQz7vLr
      """,
    good: r"""
      DB_PASSWORD=
      """,
  })
  "insecure-http" => some(Doc {
    text: "Code connects to or links a plain http:// URL. Anyone on the network path (public Wi-Fi, a compromised router, a proxy) can read the traffic and change the response, including injecting scripts or swapping downloads. Localhost, XML namespaces and schema URLs are ignored; a host that only speaks HTTP inside a trusted network is an acceptable exception.",
    bad: r"""
      resp = requests.get("http://api.payments.io/v1/charges")
      """,
    good: r"""
      resp = requests.get("https://api.payments.io/v1/charges")
      """,
  })

  // ---- Python ----
  "py-eval" => some(Doc {
    text: "eval() runs its argument as Python code with the caller's privileges. If any part of the string comes from a file, request or user, an attacker can run arbitrary commands (__import__('os').system(...)). For literal data, ast.literal_eval or json is enough; calls on trusted, constant strings are a false positive but are rarely needed.",
    bad: r"""
      settings = eval(open("settings.txt").read())
      """,
    good: r"""
      settings = ast.literal_eval(open("settings.txt").read())
      """,
  })
  "py-exec" => some(Doc {
    text: "exec() runs a string as Python statements, so whoever controls the string controls the process. It also hides code from linters, type checkers and readers. Dispatching through a dict of functions or using importlib covers most uses; code generators that exec their own fixed templates are an acceptable exception.",
    bad: r"""
      def run_hook(name, args):
          exec(f"{name}(*args)")
      """,
    good: r"""
      HOOKS = {"resize": resize, "notify": notify}

      def run_hook(name, args):
          HOOKS[name](*args)
      """,
  })
  "py-pickle" => some(Doc {
    text: "Unpickling calls constructors named in the data, so a crafted pickle runs arbitrary code during pickle.loads. Data from a request, a cache shared with other services or a downloaded file must not be unpickled. Pickles your own process wrote to a location only it can write are acceptable.",
    bad: r"""
      order = pickle.loads(request.body)
      """,
    good: r"""
      order = Order(**json.loads(request.body))
      """,
  })
  "py-yaml-load" => some(Doc {
    text: "yaml.load with the default or full loader can construct arbitrary Python objects from tags like !!python/object, which leads to code execution on untrusted input. Plain configuration only needs maps, lists and scalars. Calls that pass SafeLoader or BaseLoader are not flagged.",
    bad: r"""
      with open(path) as f:
          config = yaml.load(f, Loader=yaml.Loader)
      """,
    good: r"""
      with open(path) as f:
          config = yaml.safe_load(f)
      """,
  })
  "py-shell-true" => some(Doc {
    text: "With shell=True the command string goes to /bin/sh, so a file name or argument containing ; or $(...) runs extra commands. Passing a list runs the program directly and each argument arrives intact, spaces and all. A fixed command string with no interpolated values is safe, though still easier to break.",
    bad: r"""
      subprocess.run(f"convert {upload} thumb.png", shell=True)
      """,
    good: r"""
      subprocess.run(["convert", upload, "thumb.png"], check=True)
      """,
  })
  "py-os-system" => some(Doc {
    text: "os.system and os.popen hand the whole string to the shell, so any interpolated value can inject commands, and their error handling is limited to an exit status. subprocess with an argument list avoids the shell and raises on failure with check=True. A constant command with no external input is a low-risk false positive.",
    bad: r"""
      os.system("tar czf backup.tgz " + folder)
      """,
    good: r"""
      subprocess.run(["tar", "czf", "backup.tgz", folder], check=True)
      """,
  })
  "py-weak-hash" => some(Doc {
    text: "MD5 and SHA-1 have practical collision attacks, and both are far too fast for hashing passwords. Using them for signatures, tokens or password storage lets attackers forge values or brute-force them cheaply. Checksums and cache keys are fine: say so with usedforsecurity=False, which this rule respects.",
    bad: r"""
      token_hash = hashlib.sha1(token.encode()).hexdigest()
      """,
    good: r"""
      token_hash = hashlib.sha256(token.encode()).hexdigest()
      """,
  })
  "py-tls-off" => some(Doc {
    text: "verify=False makes requests (and similar clients) accept any certificate, so anyone on the network path can impersonate the server and read or change the traffic, credentials included. It is often added to get past a self-signed or internal CA. Point verify at that CA bundle instead.",
    bad: r"""
      resp = requests.get(url, verify=False)
      """,
    good: r"""
      resp = requests.get(url, verify="/etc/ssl/certs/internal-ca.pem")
      """,
  })
  "py-sql-format" => some(Doc {
    text: "The SQL passed to execute() is built with an f-string, %, + or .format, so a quote in the value changes the query: classic SQL injection, which can dump or delete data. Placeholders let the driver send values separately from the query text. Formatting in table or column names from a fixed allow-list is a false positive.",
    bad: r"""
      cur.execute(f"SELECT * FROM users WHERE email = '{email}'")
      """,
    good: r"""
      cur.execute("SELECT * FROM users WHERE email = %s", (email,))
      """,
  })
  "py-debug" => some(Doc {
    text: "DEBUG = True in settings makes frameworks like Django and Flask show stack traces, settings and source code on errors, and some enable an interactive debugger that runs code. If it reaches production, any visitor who triggers an error sees them. A settings file used only for local development is fine; read the value from the environment elsewhere.",
    bad: r"""
      DEBUG = True
      """,
    good: r"""
      DEBUG = os.environ.get("DJANGO_DEBUG") == "1"
      """,
  })
  "py-mktemp" => some(Doc {
    text: "tempfile.mktemp only returns a name; between that and opening the file, another process can create a file or symlink at that path. On shared machines that lets an attacker read the data or redirect the write to a file of their choice. mkstemp and NamedTemporaryFile create the file atomically.",
    bad: r"""
      path = tempfile.mktemp(suffix=".csv")
      with open(path, "w") as f:
          f.write(report)
      """,
    good: r"""
      with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as f:
          f.write(report)
      """,
  })
  "py-insecure-random" => some(Doc {
    text: "The random module is a Mersenne Twister: after seeing enough outputs, an attacker can predict the rest. Tokens, passwords, session ids and reset codes made with it can be guessed. The rule only fires when the line mentions a secret-sounding word; shuffling, sampling and simulations are fine with random.",
    bad: r"""
      reset_token = "".join(random.choice(ALPHABET) for _ in range(32))
      """,
    good: r"""
      reset_token = secrets.token_urlsafe(32)
      """,
  })
  "py-assert-auth" => some(Doc {
    text: "assert statements are removed when Python runs with -O or PYTHONOPTIMIZE, so an authorization check written as an assert silently disappears in that deployment. Permission checks must be ordinary if statements that raise. Asserts in tests are fine.",
    bad: r"""
      def delete_user(actor, user_id):
          assert actor.is_admin, "admins only"
          db.delete(user_id)
      """,
    good: r"""
      def delete_user(actor, user_id):
          if not actor.is_admin:
              raise PermissionError("admins only")
          db.delete(user_id)
      """,
  })
  "py-bare-except" => some(Doc {
    text: "A bare except: catches everything, including KeyboardInterrupt, SystemExit and errors from typos, so Ctrl-C stops working and real bugs turn into silent fallbacks. Name the exceptions you expect. A top-level handler that logs and re-raises is the one reasonable use, and except BaseException: says that more clearly.",
    bad: r"""
      try:
          port = int(os.environ["PORT"])
      except:
          port = 8000
      """,
    good: r"""
      try:
          port = int(os.environ["PORT"])
      except (KeyError, ValueError):
          port = 8000
      """,
  })
  "py-except-pass" => some(Doc {
    text: "An except clause whose whole body is pass discards the error, so failures disappear and show up later as wrong data that is hard to trace. Only the one-line form (except X: pass) is detected. Ignoring one specific, expected exception is fine; contextlib.suppress states that intent clearly.",
    bad: r"""
      try:
          os.remove(lock_path)
      except OSError: pass
      """,
    good: r"""
      with contextlib.suppress(FileNotFoundError):
          os.remove(lock_path)
      """,
  })
  "py-mutable-default" => some(Doc {
    text: "Default values are evaluated once, when the def runs, so a default list, dict or set is shared by every call that doesn't pass one. Items added in one call show up in the next, which looks like data leaking between requests. If the function never mutates the default it works, but None plus a fresh value is the safe habit.",
    bad: r"""
      def add_tag(tag, tags=[]):
          tags.append(tag)
          return tags
      """,
    good: r"""
      def add_tag(tag, tags=None):
          tags = [] if tags is None else tags
          tags.append(tag)
          return tags
      """,
  })
  "py-star-import" => some(Doc {
    text: "from module import * pulls every public name into the namespace, so readers and tools can't tell where a name comes from, and a new name in the module can silently shadow one of yours. Package __init__.py files that re-export a submodule on purpose are a common acceptable case.",
    bad: r"""
      from os.path import *
      """,
    good: r"""
      from os.path import exists, join
      """,
  })
  "py-global" => some(Doc {
    text: "A global statement lets a function rebind module state, so its result depends on what ran before it. That makes tests order-dependent and breaks under threads or multiple app instances. Small scripts and one-time module setup are acceptable.",
    bad: r"""
      hits = 0

      def record_hit():
          global hits
          hits += 1
      """,
    good: r"""
      class Counter:
          def __init__(self):
              self.hits = 0

          def record_hit(self):
              self.hits += 1
      """,
  })
  "py-type-ignore" => some(Doc {
    text: "A # type: ignore comment turns off type checking for the line, including errors added later. Often the checker found a real None or type mismatch that will fail at runtime. Ignoring a known stub gap in a third-party library is fine; prefer a narrow form like # type: ignore[import] with a note.",
    bad: r"""
      user = find_user(user_id)
      send_welcome(user.email)  # type: ignore
      """,
    good: r"""
      user = find_user(user_id)
      if user is None:
          raise LookupError(user_id)
      send_welcome(user.email)
      """,
  })
  "py-noqa" => some(Doc {
    text: "A # noqa comment silences flake8 or ruff for the line; a bare one silences every check, including ones added later. Suppressions pile up and hide real problems. A noqa naming one code, with a reason nearby, is fine for deliberate exceptions such as re-exports.",
    bad: r"""
      import os, sys  # noqa
      """,
    good: r"""
      import os
      import sys
      """,
  })

  // ---- JavaScript / TypeScript ----
  "js-eval" => some(Doc {
    text: "eval() runs a string as JavaScript with access to the surrounding scope. If any part of it comes from the URL, a message, storage or a server response, it is a script injection hole, and it also blocks strict Content Security Policies. Data needs a parser (JSON.parse), not an evaluator.",
    bad: r"""
      const settings = eval("(" + text + ")");
      """,
    good: r"""
      const settings = JSON.parse(text);
      """,
  })
  "js-new-function" => some(Doc {
    text: "new Function(...) compiles a string into a function, which is eval with a different spelling: input that reaches the body runs as code. It also needs unsafe-eval under a Content Security Policy. Template engines that compile their own trusted templates at build time are the usual acceptable case.",
    bad: r"""
      const apply = new Function("a", "b", "return a " + op + " b");
      """,
    good: r"""
      const OPS = { "+": (a, b) => a + b, "-": (a, b) => a - b };
      const apply = OPS[op];
      """,
  })
  "js-string-timer" => some(Doc {
    text: "setTimeout and setInterval evaluate a string first argument like eval, so anything concatenated into it runs as code. Strings are also slower and invisible to bundlers and linters. A function does the same job.",
    bad: r"""
      setTimeout("refresh('" + panelId + "')", 1000);
      """,
    good: r"""
      setTimeout(() => refresh(panelId), 1000);
      """,
  })
  "js-inner-html" => some(Doc {
    text: "Assigning to innerHTML or outerHTML parses the string as HTML, so user data containing <img onerror=...> runs script in your page (XSS) and can steal sessions. For text, textContent never interprets markup. Static markup with no interpolated data is a false positive.",
    bad: r"""
      el.innerHTML = "<b>" + user.name + "</b>";
      """,
    good: r"""
      const b = document.createElement("b");
      b.textContent = user.name;
      el.replaceChildren(b);
      """,
  })
  "js-document-write" => some(Doc {
    text: "document.write inserts raw HTML into the page, so interpolated data becomes markup and script (XSS). It also blocks parsing and wipes the whole document if called after load. Build nodes instead.",
    bad: r"""
      document.write("<p>Hello " + params.get("name") + "</p>");
      """,
    good: r"""
      const p = document.createElement("p");
      p.textContent = "Hello " + params.get("name");
      document.body.append(p);
      """,
  })
  "js-dangerous-html" => some(Doc {
    text: "dangerouslySetInnerHTML bypasses React's escaping, so any user-controlled part of the HTML can run script in your users' browsers. It fires on every use, sanitized or not, because the rule can't see where the HTML came from. HTML you sanitize with DOMPurify or produce from trusted Markdown is acceptable; suppress it with a reason saying so.",
    bad: r"""
      <div className="comment" dangerouslySetInnerHTML={{ __html: comment.body }} />
      """,
    good: r"""
      <div className="comment">{comment.body}</div>
      """,
  })
  "js-exec" => some(Doc {
    text: "child_process.exec and execSync run the command through a shell, so a branch name or file name containing ; or $(...) executes extra commands. execFile and spawn take the program and an argument array and skip the shell. A fixed command string with no interpolation is low risk.",
    bad: r"""
      exec("git log --oneline " + branch, (err, out) => show(out));
      """,
    good: r"""
      execFile("git", ["log", "--oneline", branch], (err, out) => show(out));
      """,
  })
  "js-tls-off" => some(Doc {
    text: "rejectUnauthorized: false, or NODE_TLS_REJECT_UNAUTHORIZED=0, makes Node accept any certificate, so a man in the middle can read and modify HTTPS traffic, tokens included. The environment variable turns it off for the whole process. To trust a private CA, pass it with the ca option.",
    bad: r"""
      const agent = new https.Agent({ rejectUnauthorized: false });
      """,
    good: r"""
      const agent = new https.Agent({ ca: fs.readFileSync("internal-ca.pem") });
      """,
  })
  "js-weak-hash" => some(Doc {
    text: "createHash('md5') and createHash('sha1') produce hashes with known collision attacks that are also cheap to brute-force. Used for signatures, tokens or passwords, they let attackers forge or recover values. Cache keys, ETags and non-security checksums are acceptable.",
    bad: r"""
      const digest = crypto.createHash("sha1").update(apiToken).digest("hex");
      """,
    good: r"""
      const digest = crypto.createHash("sha256").update(apiToken).digest("hex");
      """,
  })
  "js-sql-concat" => some(Doc {
    text: "A query string passed to query(), execute() or raw() is built with + or a template literal, so a quote in the value rewrites the SQL (SQL injection). Every major driver supports placeholders that send values separately. Tagged-template helpers that parameterize for you (sql`...`) aren't flagged.",
    bad: r"""
      const rows = await db.query(`SELECT * FROM users WHERE email = '${email}'`);
      """,
    good: r"""
      const rows = await db.query("SELECT * FROM users WHERE email = $1", [email]);
      """,
  })
  "js-insecure-random" => some(Doc {
    text: "Math.random is not cryptographically secure; its output can be predicted from earlier values in some engines. Session ids, tokens and passwords made with it can be guessed. The rule only fires when the line mentions a secret-sounding word; for UI jitter or sampling Math.random is fine.",
    bad: r"""
      const sessionId = Math.random().toString(36).slice(2);
      """,
    good: r"""
      const sessionId = crypto.randomUUID();
      """,
  })
  "js-postmessage-any" => some(Doc {
    text: "postMessage with a target origin of '*' delivers the message to whatever page is in that window at the time, which may be an attacker's page after a redirect. Tokens or user data sent this way can leak. Name the expected origin; broadcasting data that is genuinely public is acceptable.",
    bad: r"""
      window.parent.postMessage({ type: "auth", token }, "*");
      """,
    good: r"""
      window.parent.postMessage({ type: "auth", token }, "https://app.acme.io");
      """,
  })
  "js-token-storage" => some(Doc {
    text: "Anything in localStorage can be read by any script on the origin, so a single XSS bug or compromised dependency can copy users' tokens and use them elsewhere. An httpOnly, Secure, SameSite cookie keeps the token out of reach of scripts. Non-sensitive values that happen to have token in the key are a false positive.",
    bad: r"""
      localStorage.setItem("authToken", data.token);
      """,
    good: r"""
      // The server sets the token as an httpOnly cookie on login.
      await fetch("/login", { method: "POST", body, credentials: "include" });
      """,
  })
  "js-loose-eq" => some(Doc {
    text: "== and != convert types before comparing, so 0 == '', '0' == false and null == undefined are all true. That hides bugs where a value has the wrong type. x == null to test for both null and undefined is a deliberate idiom, and acceptable.",
    bad: r"""
      if (count == "0") showEmpty();
      """,
    good: r"""
      if (count === 0) showEmpty();
      """,
  })
  "js-var" => some(Doc {
    text: "var is scoped to the whole function and hoisted, so a variable declared in a loop or block leaks out of it, and closures in loops all see the last value. let and const are block-scoped, and const also prevents reassignment. Old code that must run in pre-ES2015 browsers without a build step is the only real reason left.",
    bad: r"""
      for (var i = 0; i < buttons.length; i++) {
        buttons[i].onclick = () => select(i);
      }
      """,
    good: r"""
      for (let i = 0; i < buttons.length; i++) {
        buttons[i].onclick = () => select(i);
      }
      """,
  })
  "js-console" => some(Doc {
    text: "console.log, console.debug and console.trace calls left from debugging clutter the browser console and server logs, and can print tokens or personal data. Command-line tools that print with console.log on purpose are a false positive. Test files are skipped.",
    bad: r"""
      console.log("checkout", cart, user);
      """,
    good: r"""
      logger.debug("checkout", { items: cart.items.length });
      """,
  })
  "test-nondeterministic" => some(Doc {
    text: "The assertion compares with the current time or a random value, so the result depends on when and how the test runs: it fails at midnight, on a slow CI machine or one run in a hundred, and people learn to rerun it instead of reading it. Freeze the clock (freezegun, jest.useFakeTimers, a Clock parameter) or seed the generator. Reported only when nothing in the file already does.",
    bad: r"""
      def test_token_expiry():
          token = make_token()
          assert token.expires > time.time()
      """,
    good: r"""
      @freeze_time("2024-01-01 12:00")
      def test_token_expiry():
          assert make_token().expires == datetime(2024, 1, 1, 13, 0)
      """,
  })
  "test-real-network" => some(Doc {
    text: "The test calls a real external server. It is slow, fails when the network or that service is down, can change answers under you, and can't test timeouts or error responses. Mock the HTTP layer (responses, requests_mock, nock, msw, httptest) or record responses once (vcrpy). Local servers (localhost, 127.0.0.1) and files that already use a mocking library aren't reported.",
    bad: r"""
      def test_repo_info():
          r = requests.get("https://api.github.com/repos/acme/shop")
          assert r.status_code == 200
      """,
    good: r"""
      @responses.activate
      def test_repo_info():
          responses.get("https://api.github.com/repos/acme/shop", json={"stars": 3})
          assert repo_info("acme/shop").stars == 3
      """,
  })
  "test-mocks-subject" => some(Doc {
    text: "The test replaces a function with a mock that returns a fixed value, then asserts on calling that same function. It checks that the mock works; the real code never runs. Mock what the function depends on (the database, the HTTP client), not the function under test.",
    bad: r"""
      def test_total():
          with patch("shop.cart.total", return_value=30):
              assert total([10, 20]) == 30
      """,
    good: r"""
      def test_total():
          assert total([10, 20]) == 30
      """,
  })
  "test-snapshot-only" => some(Doc {
    text: "The test's only check is a snapshot match. When output changes, the snapshot is usually updated without being read, so a bug becomes the new expected value. Keep the snapshot if it helps, and add explicit checks for what must be true.",
    bad: r"""
      it("renders the price", () => {
        expect(render(<Price cents={1999} />)).toMatchSnapshot();
      });
      """,
    good: r"""
      it("renders the price", () => {
        expect(render(<Price cents={1999} />).text()).toBe("$19.99");
      });
      """,
  })
  "test-duplicate" => some(Doc {
    text: "Two tests in the file have the same body. Usually one was copied and the part that should differ (an input, an expected value) wasn't changed, so a case you think is tested isn't. Change it, or delete the copy.",
    bad: r"""
      def test_total_empty():
          assert total([]) == 0

      def test_total_one():
          assert total([]) == 0
      """,
    good: r"""
      def test_total_empty():
          assert total([]) == 0

      def test_total_one():
          assert total([5]) == 5
      """,
  })
  "test-surviving-mutant" => some(Doc {
    text: "From a mutation testing report (Stryker, PIT, cargo-mutants): the tool changed this line, for example + to - or a condition to its opposite, and every test still passed. The line runs under test, but nothing checks its result. Add an assertion that this change would break. Regenerate the report after changing tests.",
    bad: r"""
      // price.js: `subtotal + tax` became `subtotal - tax` and no test failed
      test("total", () => { total(cart); });
      """,
    good: r"""
      test("total", () => { expect(total({ subtotal: 100, tax: 8 })).toBe(108); });
      """,
  })
  "py-breakpoint" => some(Doc {
    text: "breakpoint() and pdb.set_trace() stop the program and wait for someone at a terminal. Left in, a request handler or a job hangs on that line. It is always a leftover; `sift fix` removes it.",
    bad: r"""
      def total(cart):
          breakpoint()
          return sum(i.price for i in cart)
      """,
    good: r"""
      def total(cart):
          return sum(i.price for i in cart)
      """,
  })
  "js-debugger" => some(Doc {
    text: "A debugger statement pauses execution whenever developer tools are open, which stops the page for anyone with them open, users included. It is always a leftover. Remove it.",
    bad: r"""
      function applyDiscount(cart) {
        debugger;
        return cart.total * 0.9;
      }
      """,
    good: r"""
      function applyDiscount(cart) {
        return cart.total * 0.9;
      }
      """,
  })
  "js-empty-catch" => some(Doc {
    text: "An empty catch block throws the error away, so failures go unnoticed and show up later as missing data or odd behavior. Only the one-line form (catch (e) {{}}) is detected. When ignoring an error is right, a comment in the block saying why is enough.",
    bad: r"""
      try { await cache.clear(); } catch (e) {}
      """,
    good: r"""
      try { await cache.clear(); } catch (e) { log.warn("cache clear failed", e); }
      """,
  })
  "ts-any" => some(Doc {
    text: "A value typed any is unchecked: TypeScript lets you call any method on it and pass it anywhere, so type errors spread silently and surface at runtime. unknown forces a check before use. any at the edge of untyped third-party code, narrowed right away, is acceptable.",
    bad: r"""
      function total(order: any) {
        return order.items.reduce((s, i) => s + i.price, 0);
      }
      """,
    good: r"""
      function total(order: Order) {
        return order.items.reduce((s, i) => s + i.price, 0);
      }
      """,
  })
  "ts-non-null" => some(Doc {
    text: "The postfix ! tells TypeScript a value can't be null or undefined without checking, so if it is, the code crashes with a TypeError at runtime. Optional chaining or an explicit check handles the missing case. It is fine right after a check the compiler can't follow, such as a Map.has.",
    bad: r"""
      const city = user.address!.city;
      """,
    good: r"""
      const city = user.address?.city ?? "unknown";
      """,
  })
  "js-suppression" => some(Doc {
    text: "@ts-ignore, @ts-nocheck, @ts-expect-error and eslint-disable comments hide type and lint errors, including new ones introduced later on the same line or file. They often cover a real bug. A narrow, commented suppression for a library typing bug is fine; prefer @ts-expect-error, which complains once the error is gone.",
    bad: r"""
      // @ts-ignore
      const port = config.port + 1;
      """,
    good: r"""
      const port = Number(config.port) + 1;
      """,
  })

  // ---- Auk ----
  "auk-hole" => some(Doc {
    text: "A ?? hole type-checks but panics if reached, and auk build refuses to build a program that contains one. It marks code that was never finished. Holes are normal while sketching; they shouldn't be committed to a branch others build.",
    bad: r"""
      fn refund(o: Order): Receipt! = ??
      """,
    good: r"""
      fn refund(o: Order): Receipt! = fail("refunds are not supported yet")
      """,
  })
  "auk-unwrap" => some(Doc {
    text: "Postfix ! unwraps a T? or T! and panics if the value is missing or an error, which takes down the task or program on bad input. ? passes the problem to the caller, and else supplies a default. It is fine where absence really is a bug (a value checked just above) and in tests, which are skipped.",
    bad: r"""
      let port = int.parse(env.get("PORT") else "8080")!
      """,
    good: r"""
      let port = int.parse(env.get("PORT") else "") else 8080
      """,
  })
  "auk-peek" => some(Doc {
    text: "peek prints the expression and its value to the output every time the line runs. Left in, it spams logs, can print sensitive values and changes program output. Remove it once the debugging is done.",
    bad: r"""
      let total = peek items.map(i => i.price).sum()
      """,
    good: r"""
      let total = items.map(i => i.price).sum()
      """,
  })
  "auk-ffi" => some(Doc {
    text: "extern fn binds a C function, which runs outside Auk's memory safety: a wrong prototype, a bad pointer or a buffer overrun corrupts memory, and a crash in C can't be caught. The rule reports once per file so the bindings get a review. A small, reviewed binding module is acceptable; prefer an Auk package when one exists.",
    bad: r"""
      extern fn crc32(crc: int, buf: [int], len: int): int =
        "unsigned long crc32(unsigned long, const unsigned char *, unsigned int)"
      """,
    good: r"""
      let sum = hash.crc32(bytes)
      """,
  })
  "auk-shell" => some(Doc {
    text: "proc.run with sh, bash or cmd as the program runs its arguments through a shell, so a file name or input containing ; or $(...) runs extra commands. Calling the program directly passes each argument as-is. A fixed script with no interpolated values is low risk.",
    bad: r"""
      let out = proc.run("sh", ["-c", "convert {path} thumb.png"])?
      """,
    good: r"""
      let out = proc.run("convert", [path, "thumb.png"])?
      """,
  })
  "auk-plain-tcp" => some(Doc {
    text: "net.tcp opens an unencrypted connection: anyone on the network path can read and alter what is sent, credentials included. net.tls verifies the server certificate and encrypts the traffic. Plain TCP to localhost or for a protocol that adds its own encryption is fine.",
    bad: r"""
      let conn = net.tcp("api.payments.io", 80)?
      """,
    good: r"""
      let conn = net.tls("api.payments.io", 443)?
      """,
  })
  "auk-insecure-random" => some(Doc {
    text: "rand.int, rand.float, rand.choice and rand.shuffle use a fast, predictable generator, so tokens, passwords and nonces made with them can be guessed. rand.bytes draws from the operating system's secure source. The rule only fires when the line mentions a secret-sounding word; games and simulations are fine.",
    bad: r"""
      let token = (0..32).map(_ => rand.choice(ALPHABET)).join("")
      """,
    good: r"""
      let token = rand.bytes(16).map(b => "{b:02x}").join("")
      """,
  })

  // ---- Rust ----
  "rs-unsafe" => some(Doc {
    text: "An unsafe block or impl turns off borrow and bounds checks for what's inside, so a mistake there is undefined behavior: memory corruption, wrong results or exploitable crashes. A // SAFETY: comment on the line or up to three lines above, stating why the invariants hold, satisfies the rule and helps reviewers check it. Test code is skipped.",
    bad: r"""
      let text = unsafe { std::str::from_utf8_unchecked(&buf) };
      """,
    good: r"""
      // SAFETY: `buf` came from String::into_bytes above, so it is valid UTF-8.
      let text = unsafe { std::str::from_utf8_unchecked(&buf) };
      """,
  })
  "rs-transmute" => some(Doc {
    text: "mem::transmute reinterprets the bits of one type as another with no checks on size alignment, validity or lifetimes, so a wrong type is undefined behavior. Most uses have a safe replacement: from_ne_bytes and to_ne_bytes, as casts, pointer casts, or the bytemuck crate. A transmute with a // SAFETY: note and no safe alternative is acceptable; suppress it with a reason.",
    bad: r"""
      let n: u32 = unsafe { std::mem::transmute(bytes) };
      """,
    good: r"""
      let n = u32::from_ne_bytes(bytes);
      """,
  })
  "rs-static-mut" => some(Doc {
    text: "A static mut can be read and written from any thread without synchronization, which is a data race and undefined behavior, and since Rust 2024 even taking a reference to one is an error. Atomics, Mutex, OnceLock or thread_local! give the same global with defined behavior. Single-threaded embedded code with interrupts disabled is the classic exception.",
    bad: r"""
      static mut REQUESTS: u64 = 0;
      """,
    good: r"""
      static REQUESTS: AtomicU64 = AtomicU64::new(0);
      """,
  })
  "rs-shell" => some(Doc {
    text: "Command::new(\"sh\") (or bash, cmd.exe, powershell) runs a command line through a shell, so a value formatted into it can add commands with ; or $(...). Running the program directly with .arg/.args passes each argument intact. A fixed script with no interpolated input is low risk; test code is skipped.",
    bad: r"""
      Command::new("sh").arg("-c").arg(format!("tar czf out.tgz {}", dir)).status()?;
      """,
    good: r"""
      Command::new("tar").args(["czf", "out.tgz", dir]).status()?;
      """,
  })
  "rs-tls-off" => some(Doc {
    text: "danger_accept_invalid_certs(true), danger_accept_invalid_hostnames(true), SslVerifyMode::NONE or a custom certificate verifier turn off the checks that prove you're talking to the real server. Anyone on the network path can then read and change the traffic. To trust an internal CA, add it as a root certificate instead.",
    bad: r"""
      let client = reqwest::Client::builder()
          .danger_accept_invalid_certs(true)
          .build()?;
      """,
    good: r"""
      let client = reqwest::Client::builder()
          .add_root_certificate(internal_ca)
          .build()?;
      """,
  })
  "rs-sql-format" => some(Doc {
    text: "The SQL passed to query, execute, prepare and friends is built with format!, so a quote in a value changes the statement (SQL injection). sqlx, rusqlite, postgres and diesel all bind parameters separately from the query text. Formatting in identifiers chosen from a fixed list is a false positive.",
    bad: r"""
      conn.execute(&format!("DELETE FROM sessions WHERE user = '{}'", user), [])?;
      """,
    good: r"""
      conn.execute("DELETE FROM sessions WHERE user = ?1", params![user])?;
      """,
  })
  "rs-weak-hash" => some(Doc {
    text: "The md5, md-5 and sha1 crates implement hashes with practical collision attacks that are also fast to brute-force. Used for signatures, tokens or passwords, they let attackers forge or recover values. Non-security uses such as cache keys or matching a legacy file format are acceptable.",
    bad: r"""
      let digest = md5::compute(token.as_bytes());
      """,
    good: r"""
      let digest = Sha256::digest(token.as_bytes());
      """,
  })
  "rs-unwrap" => some(Doc {
    text: "unwrap() panics on None or Err, so a missing file, bad input or network error crashes the thread with a message that says little about the cause. ? passes the error to the caller, and expect(\"...\") at least documents why it can't fail. It is fine where failure really is impossible, and in tests, which are skipped.",
    bad: r"""
      let cfg: Config = toml::from_str(&text).unwrap();
      """,
    good: r"""
      let cfg: Config = toml::from_str(&text)?;
      """,
  })
  "rs-panic" => some(Doc {
    text: "panic! in library or service code unwinds the thread (or aborts the process), turning a recoverable condition like a missing record into a crash for every caller. Returning a Result lets the caller decide. Panicking on a broken internal invariant is legitimate; tests are skipped.",
    bad: r"""
      let user = match users.get(&id) {
          Some(u) => u,
          None => panic!("user {} not found", id),
      };
      """,
    good: r"""
      let user = users.get(&id).ok_or(Error::NotFound(id))?;
      """,
  })
  "rs-todo" => some(Doc {
    text: "todo!() and unimplemented!() compile but panic when reached, so a code path that looks finished crashes in production. They are normal while drafting. Before merging, implement the path or return an error the caller can handle.",
    bad: r"""
      fn refund(&self, order: &Order) -> Result<Receipt> {
          todo!()
      }
      """,
    good: r"""
      fn refund(&self, order: &Order) -> Result<Receipt> {
          Err(Error::Unsupported("refunds"))
      }
      """,
  })
  "rs-dbg" => some(Doc {
    text: "dbg! prints the expression, its value and the source location to stderr, in release builds too. Left in, it clutters output and can print sensitive data. Use the log or tracing crates for output you mean to keep.",
    bad: r"""
      let total = dbg!(items.iter().map(|i| i.price).sum::<u64>());
      """,
    good: r"""
      let total = items.iter().map(|i| i.price).sum::<u64>();
      """,
  })
  "rs-allow" => some(Doc {
    text: "#[allow(...)] and #![allow(...)] silence compiler or Clippy lints; a crate-level one hides every future instance too. The warning is often pointing at dead code or a real bug. A narrow allow on one item with a comment explaining why is fine, and #[expect(...)] is better since it warns once the lint stops firing.",
    bad: r"""
      #[allow(dead_code)]
      fn legacy_import(path: &Path) -> Result<()> { Ok(()) }
      """,
    good: r"""
      // legacy_import removed: nothing called it.
      """,
  })
  "rs-mem-forget" => some(Doc {
    text: "mem::forget leaks the value: its destructor never runs, so files, locks, sockets and memory it owns are never released. Code that hands ownership elsewhere usually has a dedicated API (into_raw_fd, into_raw, Box::leak) or can use ManuallyDrop, which makes the intent explicit. Deliberate leaks in FFI hand-offs are acceptable.",
    bad: r"""
      let fd = file.as_raw_fd();
      std::mem::forget(file);
      """,
    good: r"""
      let fd = file.into_raw_fd();
      """,
  })

  // ---- Structural checks ----
  "long-function" => some(Doc {
    text: "The function has more lines than the limit (50 by default; twice that is reported as high). Long functions usually do several jobs, which makes them hard to read, test and change without side effects. Generated code and flat tables of data are acceptable; raise the limit with func_lines in .sift.toml if your codebase's norm differs.",
    bad: r"""
      def import_orders(path):
          # ... 120 lines: open the CSV, parse and validate rows, dedupe,
          # write to the database, email customers, print a summary ...
      """,
    good: r"""
      def import_orders(path):
          rows = validate(parse_csv(path))
          orders = save(dedupe(rows))
          notify_customers(orders)
          return summary(orders)
      """,
  })
  "complexity" => some(Doc {
    text: "Cyclomatic complexity counts the independent paths through a function: one plus each if, loop, case, catch and boolean operator. Above the limit (10 by default) a function needs many tests to cover and is easy to break when one branch changes. A flat switch over many simple cases scores high but can be fine; a lookup table often reads better anyway.",
    bad: r"""
      def shipping(order):
          if order.country == "US" and order.express: return 25
          elif order.country == "US" or order.country == "CA": return 10
          elif order.country in EU and order.weight > 20 and not order.po_box: return 40
          elif order.country in EU or order.country == "UK": return 15
          elif order.digital or order.pickup: return 0
          return 50
      """,
    good: r"""
      def shipping(order):
          if order.digital or order.pickup:
              return 0
          return base_rate(order) + express_fee(order)
      """,
  })
  "too-many-params" => some(Doc {
    text: "The function takes more parameters than the limit (5 by default). Long parameter lists are easy to call with arguments in the wrong order, and every new option changes every call site. Grouping related values in a struct, dataclass or options object fixes both; self and this are not counted.",
    bad: r"""
      def create_user(name, email, password, role, team, locale, timezone):
          ...
      """,
    good: r"""
      def create_user(new: NewUser):
          ...
      """,
  })
  "deep-nesting" => some(Doc {
    text: "The function's body nests blocks deeper than the limit (4 by default). Each level adds a condition the reader has to hold in mind, and the important line ends up far to the right. Early returns, continue and small helper functions flatten it; deeply nested data literals can be a false positive.",
    bad: r"""
      def remind_overdue(users):
          for user in users:
              if user.active:
                  for order in user.orders:
                      if order.unpaid:
                          if order.overdue:
                              remind(user, order)
      """,
    good: r"""
      def remind_overdue(users):
          for user in users:
              if user.active:
                  for order in overdue_unpaid(user.orders):
                      remind(user, order)
      """,
  })
  "long-file" => some(Doc {
    text: "The file has more lines than the limit (500 by default; twice that is high). Large files usually mix several concerns, cause merge conflicts and are slow to navigate. Generated files and data tables are acceptable; exclude them or raise file_lines in .sift.toml.",
    bad: r"""
      # billing.py: 1,400 lines of models, API handlers, tax rules,
      # PDF rendering and email templates
      """,
    good: r"""
      # billing/models.py, billing/api.py, billing/tax.py,
      # billing/pdf.py, billing/emails.py: one concern each
      """,
  })
  "long-lines" => some(Doc {
    text: "Some lines are longer than the limit (120 characters by default); the finding points at the first and counts the rest. Long lines force horizontal scrolling and make side-by-side diffs hard to read. URLs and long string literals are common acceptable cases.",
    bad: r"""
      invoice = Invoice(customer=customer, items=cart.items, currency=customer.currency, due=today + timedelta(days=30), notes=notes)
      """,
    good: r"""
      invoice = Invoice(
          customer=customer,
          items=cart.items,
          currency=customer.currency,
          due=today + timedelta(days=30),
          notes=notes,
      )
      """,
  })
  "mixed-indent" => some(Doc {
    text: "The file indents some lines with tabs and others with spaces. Editors with different tab widths show the code differently, and in Python a mix can change which block a line belongs to or raise TabError. Files whose format requires tabs (Makefiles, Go) are only a problem if they also use spaces.",
    bad: "def total(items):\n\tsubtotal = sum(items)\n    return subtotal * 1.2\n",
    good: "def total(items):\n    subtotal = sum(items)\n    return subtotal * 1.2\n",
  })
  "commented-code" => some(Doc {
    text: "Three or more consecutive comment lines look like code rather than prose. Commented-out code goes stale, misleads readers about what runs, and version control already keeps the old version. Examples in doc comments are not counted; a short commented example in a regular comment can be a false positive.",
    bad: r"""
      def total(items):
          # for item in items:
          #     if item.discount:
          #         item.price = item.price * 0.9
          return sum(i.price for i in items)
      """,
    good: r"""
      def total(items):
          return sum(i.price for i in items)
      """,
  })
  "debt-fixme" => some(Doc {
    text: "A FIXME comment marks code its author knew was broken. Unlike a tracked issue, nobody is assigned to it and it is easy to forget until it fails in production. Fix it, or file an issue and link it.",
    bad: r"""
      # FIXME: crashes when the cart is empty
      average = total / len(cart)
      """,
    good: r"""
      average = total / len(cart) if cart else 0
      """,
  })
  "debt-bug" => some(Doc {
    text: "A BUG comment records a known defect in the code next to it. Users hit it while the note waits; it belongs in the issue tracker, or better, fixed. Notes describing a bug in a third-party library you work around are better phrased as a plain explanation.",
    bad: r"""
      # BUG: rounds each line item, so totals can be off by a cent
      total = sum(round(i.price * i.qty, 2) for i in items)
      """,
    good: r"""
      total = round(sum(i.price * i.qty for i in items), 2)
      """,
  })
  "debt-hack" => some(Doc {
    text: "A HACK comment admits a workaround that the author knew was fragile. Hacks tend to become permanent and break when the thing they work around changes. Replace it with a proper fix, or explain what it works around and when it can go.",
    bad: r"""
      save(order)
      # HACK: wait for the replica to catch up
      time.sleep(2)
      order = load(order.id)
      """,
    good: r"""
      save(order)
      order = load(order.id, from_primary=True)
      """,
  })
  "debt-xxx" => some(Doc {
    text: "An XXX comment flags something questionable or dangerous that still needs attention. It carries no owner or deadline, so it tends to stay. Resolve it, or replace it with an issue link and a plain explanation.",
    bad: r"""
      # XXX: assumes every timestamp is UTC
      created = datetime.fromisoformat(row["created"])
      """,
    good: r"""
      created = datetime.fromisoformat(row["created"]).astimezone(timezone.utc)
      """,
  })
  "debt-todo" => some(Doc {
    text: "A TODO comment marks unfinished work. A few are normal, but they accumulate and are rarely revisited, so the code quietly lacks what the note promised. Do it, or move it to the issue tracker.",
    bad: r"""
      # TODO: retry on timeout
      resp = session.get(url, timeout=5)
      """,
    good: r"""
      session.mount("https://", HTTPAdapter(max_retries=Retry(total=3)))
      resp = session.get(url, timeout=5)
      """,
  })
  "duplicate-code" => some(Doc {
    text: "A block of at least six significant lines appears in more than one place, in this file or another. A bug fixed in one copy stays in the others, and the copies drift apart. Imports, short argument lists and test files are ignored; deliberately independent copies (generated code, vendored files) are acceptable.",
    bad: r"""
      # orders.py and invoices.py both contain the same 12 lines
      # that format a customer's postal address
      """,
    good: r"""
      # addresses.py
      def format_address(customer): ...
      # orders.py and invoices.py both call format_address(customer)
      """,
  })
  "dead-code" => some(Doc {
    text: "A private or non-exported function is never referenced anywhere in the scanned project. Dead code still has to be read, kept compiling and updated in refactors, and it misleads readers about what the program does. Functions called only by reflection, a framework or code outside the scan are false positives; suppress those with a reason.",
    bad: r"""
      def _export_legacy_csv(rows):
          ...
      # nothing in the project calls _export_legacy_csv
      """,
    good: r"""
      # _export_legacy_csv deleted; version control keeps it if it's ever needed
      """,
  })
  "secret-high-entropy" => some(Doc {
    text: "A long, random-looking value (mixed case and digits, high entropy) is assigned to a name like key, token, secret or password. That is how most credentials without a known prefix look, and committed it is exposed to everyone with repository access. Hashes, UUIDs, commit ids, public keys and placeholder values are ignored; anything else that is not a secret can be suppressed with a reason.",
    bad: r"""
      SIGNING_KEY = "q8Zr2LkP0vXw7Nd3Hs9TgB4m"
      """,
    good: r"""
      SIGNING_KEY = os.environ["SIGNING_KEY"]
      """,
  })
  "secret-in-history" => some(Doc {
    text: "A secret was committed at some point and later deleted from the code, but it is still in the git history, so every clone and fork has it. Deleting the line did not make it secret again. Revoke and rotate the credential; rewriting history (git filter-repo) is optional and doesn't help copies already made.",
    // Split so secret scanners don't take the example for a real key.
    bad: "# config.py as committed last year, removed in a later commit:\nSTRIPE_KEY = \"sk_" + "live_51H8xK2LmQ9vT4nR7pW3sZ6y\"\n",
    good: r"""
      # The old key was revoked in the Stripe dashboard; the code reads the new one:
      STRIPE_KEY = os.environ["STRIPE_KEY"]
      """,
  })
  "unused-suppression" => some(Doc {
    text: "A sift:ignore comment hid no finding, usually because the code it excused was fixed or moved. Stale suppressions make readers think there is a problem, and would silently hide a new finding that appears on that line later. Remove it.",
    bad: r"""
      total = price * qty  # sift:ignore py-eval -- legacy pricing
      """,
    good: r"""
      total = price * qty
      """,
  })
  "unknown-suppression" => some(Doc {
    text: "A sift:ignore comment names a rule id Sift doesn't know, usually a typo or a renamed rule. It hides nothing, so the finding it was meant to excuse is still reported. Check the id with sift --list or sift explain.",
    bad: r"""
      config = eval(text)  # sift:ignore py-evl -- text is our own settings file
      """,
    good: r"""
      config = eval(text)  # sift:ignore py-eval -- text is our own settings file
      """,
  })
  "suppression-no-reason" => some(Doc {
    text: "With require_reason = true in .sift.toml, every sift:ignore must explain itself after --. Without a reason, reviewers can't tell a considered exception from a silenced warning, and nobody knows when it can be removed. This is only reported when the setting is on.",
    bad: r"""
      config = eval(text)  # sift:ignore py-eval
      """,
    good: r"""
      config = eval(text)  # sift:ignore py-eval -- text is our own settings file
      """,
  })
  "test-no-assert" => some(Doc {
    text: "The test runs code but never checks a result, so it passes as long as nothing throws: a function returning the wrong value, or nothing, still goes green and inflates coverage. Assertions, expect(...), t.Error/t.Fatal, pytest.raises, should_panic and helper functions in the same file that assert all count. A smoke test that only checks the call doesn't crash is a fair exception; say so with a sift:ignore and a reason.",
    bad: r"""
      def test_checkout():
          checkout(cart, card)
      """,
    good: r"""
      def test_checkout():
          receipt = checkout(cart, card)
          assert receipt.total == 42
      """,
  })
  "test-tautology" => some(Doc {
    text: "An assertion that compares a value with itself or checks a constant (assert True, expect(true).toBe(true), assertEquals(x, x)) can't fail whatever the code does. It's usually a placeholder or a copy-paste slip, and it makes a test look like it checks something. Compare the code's result with an independently known expected value.",
    bad: r"""
      test("total", () => {
        const t = total(cart);
        expect(t).toBe(t);
      });
      """,
    good: r"""
      test("total", () => {
        expect(total(cart)).toBe(42);
      });
      """,
  })
  "test-weak-assert" => some(Doc {
    text: "Every assertion in the test only checks that a result exists or is truthy (is not None, toBeDefined(), assertNotNull, a bare assert x). A wrong value passes just as well as the right one. Check the actual value, or the fields that matter; a test whose whole point is that a lookup finds something is a fair exception.",
    bad: r"""
      def test_parse():
          result = parse("2024-01-31")
          assert result is not None
      """,
    good: r"""
      def test_parse():
          assert parse("2024-01-31") == date(2024, 1, 31)
      """,
  })
  "test-swallows-failures" => some(Doc {
    text: "An empty except, catch or rescue inside a test catches the assertion error (or the exception from the code under test) and lets the test pass. The test can never fail through that path. To test that something raises, use pytest.raises, assertThrows, expect(...).toThrow() or assert_raise; otherwise let the error fail the test.",
    bad: r"""
      def test_refund():
          try:
              assert refund(order) == 10
          except Exception:
              pass
      """,
    good: r"""
      def test_refund():
          assert refund(order) == 10
      """,
  })
  "test-skipped" => some(Doc {
    text: "A skipped or disabled test (@skip, it.skip, xit, #[ignore], @Disabled, t.Skip) runs nothing, but it still reads like coverage. Skips tend to outlive the reason for them. Fix the test, delete it, or link the issue that tracks it in the skip reason.",
    bad: r"""
      @pytest.mark.skip
      def test_refund():
          assert refund(order) == 10
      """,
    good: r"""
      def test_refund():
          assert refund(order) == 10
      """,
  })
  "untested-function" => some(Doc {
    text: "Without a coverage report, Sift estimates test reach from names: this function has several branches (complexity 5 or more) and no test anywhere mentions it. It's only reported when the project has tests, and not for private helpers, which are usually tested through their callers. A coverage report (--coverage) replaces the estimate with facts: see uncovered-function.",
    bad: r"""
      # pricing.py: shipping() has 6 branches; no test file mentions `shipping`
      def shipping(country, weight, express): ...
      """,
    good: r"""
      # tests/test_pricing.py
      def test_shipping_express_us():
          assert shipping("US", 12, True) == 40
      """,
  })
  "uncovered-function" => some(Doc {
    text: "The coverage report shows that none of this function's body runs during the tests, and it has several branches (complexity 5 or more), so its bugs would ship unnoticed. It's medium when the complexity is over the limit. Coverage reports go stale: regenerate the report before trusting this, and remember that running code isn't the same as checking it (see test-no-assert).",
    bad: r"""
      # coverage.xml: lines 12-30 of discount() have hits="0"
      def discount(tier, amount): ...
      """,
    good: r"""
      def test_discount_gold_over_1000():
          assert discount("gold", 1500) == 20
      """,
  })
  _ => none
}

/// Every built-in rule and structural check that must have a doc.
let DOCUMENTED = [
  "test-nondeterministic",
  "test-real-network",
  "test-mocks-subject",
  "test-snapshot-only",
  "test-duplicate",
  "test-surviving-mutant",
  "py-breakpoint",
  "test-no-assert",
  "test-tautology",
  "test-weak-assert",
  "test-swallows-failures",
  "test-skipped",
  "untested-function",
  "uncovered-function",
  "secret-aws-key",
  "secret-private-key",
  "secret-github-token",
  "secret-slack-token",
  "secret-stripe-key",
  "secret-google-key",
  "secret-jwt",
  "secret-url-credentials",
  "secret-hardcoded",
  "secret-env-file",
  "insecure-http",
  "py-eval",
  "py-exec",
  "py-pickle",
  "py-yaml-load",
  "py-shell-true",
  "py-os-system",
  "py-weak-hash",
  "py-tls-off",
  "py-sql-format",
  "py-debug",
  "py-mktemp",
  "py-insecure-random",
  "py-assert-auth",
  "py-bare-except",
  "py-except-pass",
  "py-mutable-default",
  "py-star-import",
  "py-global",
  "py-type-ignore",
  "py-noqa",
  "js-eval",
  "js-new-function",
  "js-string-timer",
  "js-inner-html",
  "js-document-write",
  "js-dangerous-html",
  "js-exec",
  "js-tls-off",
  "js-weak-hash",
  "js-sql-concat",
  "js-insecure-random",
  "js-postmessage-any",
  "js-token-storage",
  "js-loose-eq",
  "js-var",
  "js-console",
  "js-debugger",
  "js-empty-catch",
  "ts-any",
  "ts-non-null",
  "js-suppression",
  "auk-hole",
  "auk-unwrap",
  "auk-peek",
  "auk-ffi",
  "auk-shell",
  "auk-plain-tcp",
  "auk-insecure-random",
  "rs-unsafe",
  "rs-transmute",
  "rs-static-mut",
  "rs-shell",
  "rs-tls-off",
  "rs-sql-format",
  "rs-weak-hash",
  "rs-unwrap",
  "rs-panic",
  "rs-todo",
  "rs-dbg",
  "rs-allow",
  "rs-mem-forget",
  "long-function",
  "complexity",
  "too-many-params",
  "deep-nesting",
  "long-file",
  "long-lines",
  "mixed-indent",
  "commented-code",
  "debt-fixme",
  "debt-bug",
  "debt-hack",
  "debt-xxx",
  "debt-todo",
  "duplicate-code",
  "secret-high-entropy",
  "secret-in-history",
  "unused-suppression",
  "unknown-suppression",
  "suppression-no-reason",
  "dead-code",
]

test "every built-in rule and check has a doc" {
  for id in DOCUMENTED {
    let d = builtin(id) else { return fail("no doc for {id}") }
    assert d.text != "" && d.bad != "" && d.good != ""
  }
  assert DOCUMENTED.unique().len() == DOCUMENTED.len()
  assert builtin("no-such-rule") is none
}
