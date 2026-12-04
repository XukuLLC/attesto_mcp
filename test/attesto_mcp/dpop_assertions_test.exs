defmodule AttestoMCP.Test.DPoPAssertionsTest do
  @moduledoc false
  use ExUnit.Case, async: false

  import AttestoMCP.Test.DPoPAssertions

  alias Attesto.MLDSA
  alias AttestoMCP.Plug.ProtectResource
  alias AttestoMCP.Scopes
  alias AttestoMCP.Test.DPoPReplay
  alias AttestoMCP.Test.Factory

  setup do
    %{config: Factory.config()}
  end

  test "rejects a DPoP-bound token presented as a plain Bearer", %{config: config} do
    conn = assert_dpop_bound_bearer_rejected(protect_fun(config), config, scopes: [Scopes.tools_call()])

    assert conn.status == 401
    assert JSON.decode!(conn.resp_body)["error"] == "invalid_token"
  end

  test "accepts a DPoP-bound token presented with a valid proof", %{config: config} do
    conn = assert_dpop_proof_accepted(protect_fun(config), config, scopes: [Scopes.tools_call()])

    assert conn.assigns.attesto_mcp_sender.binding == :dpop
  end

  test "supports ML-DSA access tokens and ML-DSA DPoP proofs when opted in" do
    case MLDSA.generate_key("ML-DSA-44") do
      {:ok, access_token_jwk} ->
        proof_key = Factory.dpop_jwk("ML-DSA-44")

        pq_config =
          Factory.config(
            access_token_jwk: access_token_jwk,
            post_quantum_signatures: true
          )

        rejected =
          assert_dpop_bound_bearer_rejected(protect_fun(pq_config), pq_config,
            jwk: proof_key,
            scopes: [Scopes.tools_call()]
          )

        assert rejected.status == 401

        accepted =
          assert_dpop_proof_accepted(protect_fun(pq_config), pq_config,
            jwk: proof_key,
            post_quantum: true,
            scopes: [Scopes.tools_call()]
          )

        assert accepted.assigns.attesto_mcp_sender.binding == :dpop

      {:error, reason} ->
        assert reason in [:generation_failed, :unsupported]
    end
  end

  defp protect_fun(config) do
    opts =
      ProtectResource.init(
        config: config,
        resource_audience: Factory.htu(),
        htu: &Factory.htu/1,
        replay_check: DPoPReplay.callback(),
        scopes: [Scopes.tools_call()]
      )

    fn conn -> ProtectResource.call(conn, opts) end
  end
end
