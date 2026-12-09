defmodule Demo.Accounts do
  # Deliberately bad Elixir for Sift's samples.
  require IEx
  alias Demo.Repo

  def find_by_email(email) do
    Repo.query("SELECT * FROM users WHERE email = '#{email}'")
  end

  def sort_users(params) do
    field = String.to_atom(params["sort"])
    Repo.all(from u in User, order_by: ^field)
  end

  def calculate(params) do
    {result, _} = Code.eval_string("1 + #{params["expr"]}")
    result
  end

  def thumbnail(path) do
    System.shell("convert #{path} -resize 100x100 thumb.png")
  end

  def restore(cookie) do
    :erlang.binary_to_term(Base.decode64!(cookie))
  end

  def reset_token do
    token = Enum.map(1..32, fn _ -> :rand.uniform(9) end) |> Enum.join()
    :crypto.hash(:md5, token)
  end

  def fetch(url) do
    IEx.pry()
    Req.get!(url, connect_options: [transport_opts: [verify: :verify_none]])
    |> IO.inspect(label: "response")
  end

  # credo:disable-for-next-line
  def render_bio(user), do: raw(user.bio)

  defp unused_helper(x), do: x * 2

  defp classify(n) when n > 100 do
    if n > 1000 do
      if n > 10_000 do
        if n > 100_000 do
          if n > 1_000_000 do
            :huge
          else
            :big
          end
        else
          :large
        end
      else
        :medium
      end
    else
      :small
    end
  end

  def bucket(n), do: classify(n)
end
