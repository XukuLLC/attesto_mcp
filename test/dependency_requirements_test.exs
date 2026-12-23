defmodule AttestoMCP.DependencyRequirementsTest do
  @moduledoc false
  use ExUnit.Case, async: true

  test "Plug admits the upload permission fix and rejects every earlier release" do
    requirement = requirement!(:plug)

    assert_matches(requirement, ~w(1.21.0 1.99.0))
    refute_matches(requirement, ~w(1.16.6 1.17.4 1.18.5 1.19.5 1.20.3 1.20.4 1.20.5 1.20.6 2.0.0))
  end

  test "optional integrations admit their patched or tested floors and reject the next major" do
    assert_matches(requirement!(:phoenix), ~w(1.7.26 1.8.19 1.99.0))
    refute_matches(requirement!(:phoenix), ~w(1.7.25 1.8.17 1.8.18 2.0.0))

    assert_matches(requirement!(:igniter), ~w(0.6.0 0.99.0))
    refute_matches(requirement!(:igniter), ~w(0.5.99 1.0.0))

    assert_matches(requirement!(:anubis_mcp), ~w(1.7.0 1.99.0 2.0.0 2.99.0))
    refute_matches(requirement!(:anubis_mcp), ~w(1.6.99 3.0.0))
  end

  test "JOSE admits the patched floor and rejects the next major" do
    assert_matches(requirement!(:jose), ~w(1.11.13 1.99.0))
    refute_matches(requirement!(:jose), ~w(1.11.12 2.0.0))
  end

  test "Attesto uses the hardened-core floor and test database dependencies use patched floors" do
    case dependency!(:attesto) do
      {:attesto, requirement} when is_binary(requirement) ->
        assert_matches(requirement, ~w(2.41.0 2.99.0))

        refute_matches(
          requirement,
          ~w(1.12.2 1.99.0 2.4.0 2.5.0 2.6.0 2.6.1 2.10.0 2.12.0 2.13.0 2.19.0 2.19.99 2.20.0 2.20.99 2.21.0 2.21.99 2.22.0 2.25.0 2.25.99 2.26.0 2.27.0 2.27.99 2.28.0 2.28.1 2.29.0 2.34.0 2.35.0 2.36.99 2.37.0 2.37.99 2.38.0 2.38.99 2.39.1 2.40.0 3.0.0)
        )

      {:attesto, opts} when is_list(opts) ->
        assert opts[:path], "expected the explicit ATTESTO_PATH development dependency"
    end

    assert_matches(requirement!(:db_connection), ~w(2.10.3 2.99.0))
    refute_matches(requirement!(:db_connection), ~w(2.10.2 3.0.0))

    assert_matches(requirement!(:postgrex), ~w(0.23.1 0.99.0))
    refute_matches(requirement!(:postgrex), ~w(0.22.4 0.23.0 1.0.0))
  end

  defp assert_matches(requirement, versions) do
    for version <- versions do
      assert Version.match?(version, requirement),
             "expected #{inspect(requirement)} to admit #{version}"
    end
  end

  defp refute_matches(requirement, versions) do
    for version <- versions do
      refute Version.match?(version, requirement),
             "expected #{inspect(requirement)} to reject #{version}"
    end
  end

  defp requirement!(app) do
    case dependency!(app) do
      {^app, requirement} when is_binary(requirement) -> requirement
      {^app, requirement, _opts} when is_binary(requirement) -> requirement
    end
  end

  defp dependency!(app) do
    AttestoMCP.MixProject.project()
    |> Keyword.fetch!(:deps)
    |> Enum.find(&(elem(&1, 0) == app))
  end
end
