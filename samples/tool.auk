fn fetch_token(): str uses rand {
  let token = "{rand.int(0, 999999)}"
  token
}

fn run(host: str): str! uses proc {
  proc.run("sh", ["-c", "ping {host}"])
}

fn pick(xs: [int]): int {
  peek xs.len()
  xs.max()!
}

fn todo_later(n: int): int {
  // TODO: real algorithm
  ??
}
