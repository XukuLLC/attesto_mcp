defmodule AttestoMCP.PostQuantumE2ETest do
  use ExUnit.Case, async: false

  import AttestoMCP.Test.DPoPAssertions
  import Plug.Conn
  import Plug.Test

  alias Attesto.Config
  alias Attesto.DPoP
  alias Attesto.JWS
  alias Attesto.Key
  alias Attesto.Keystore.Static
  alias Attesto.Keystore.StaticAKP
  alias Attesto.MLDSA
  alias Attesto.PrincipalKind
  alias Attesto.Token
  alias AttestoMCP.Metadata
  alias AttestoMCP.Plug.Authenticate
  alias AttestoMCP.Plug.ProtectResource
  alias AttestoMCP.Scopes
  alias AttestoMCP.Telemetry
  alias AttestoMCP.Test.DPoPReplay
  alias AttestoMCP.Test.Factory

  @audience "https://mcp.example.com/mcp"
  @scope Scopes.tools_call()

  setup do
    previous_static = Application.fetch_env(:attesto, Static)
    previous_akp = Application.fetch_env(:attesto, StaticAKP)
    generated = MLDSA.generate_key("ML-DSA-44")

    on_exit(fn ->
      restore_env(Static, previous_static)
      restore_env(StaticAKP, previous_akp)
    end)

    {:ok, generated: generated}
  end

  describe "opt-in and classical defaults" do
    test "the MCP boundary accepts an ML-DSA access token after explicit opt-in", %{generated: generated} do
      with_mldsa_key(generated, fn private_jwk ->
        config = install_config(private_jwk, true)
        token = mint!(config)

        conn =
          :post
          |> conn("/mcp")
          |> put_req_header("authorization", "Bearer " <> token)
          |> ProtectResource.call(protection(config, []))

        refute conn.halted
        assert conn.assigns.attesto_mcp_claims["sub"] == "usr_pq"
        assert conn.assigns.attesto_mcp_scopes == [@scope]
        assert Telemetry.outcome(conn) == :ok
      end)
    end

    test "the MCP boundary applies the same opt-in to an ML-DSA DPoP proof", %{generated: generated} do
      with_mldsa_key(generated, fn private_jwk ->
        config = install_config(private_jwk, true)
        {:ok, proof_key} = MLDSA.generate_key("ML-DSA-44")
        jkt = DPoP.compute_jkt(Key.public_map(proof_key))
        token = mint!(config, dpop_jkt: jkt)

        assert {:ok, proof} =
                 DPoP.Proof.build(proof_key, "POST", @audience,
                   access_token: token,
                   post_quantum: true
                 )

        conn =
          :post
          |> conn("/mcp")
          |> put_req_header("authorization", "DPoP " <> token)
          |> put_req_header("dpop", proof)
          |> ProtectResource.call(protection(config, replay_check: DPoPReplay.callback()))

        refute conn.halted
        assert conn.assigns.attesto_mcp_sender.binding == :dpop
        assert conn.assigns.attesto_mcp_sender.jkt == jkt
        assert Telemetry.outcome(conn) == :ok
      end)
    end

    test "classical defaults reject ML-DSA access tokens even when the key is configured", %{generated: generated} do
      with_mldsa_key(generated, fn private_jwk ->
        token = private_jwk |> install_config(true) |> mint!()
        config = install_config(private_jwk, false)
        refute config.post_quantum_signatures

        conn =
          :post
          |> conn("/mcp")
          |> put_req_header("authorization", "Bearer " <> token)
          |> ProtectResource.call(protection(config, []))

        assert conn.halted
        assert conn.status == 401
        assert JSON.decode!(conn.resp_body)["error"] == "invalid_token"
        assert Telemetry.outcome(conn) == :invalid_token
      end)
    end

    test "classical defaults reject ML-DSA DPoP proofs even with a classical access token", %{generated: generated} do
      with_mldsa_key(generated, fn _private_jwk ->
        classical_config = Factory.config()
        refute classical_config.post_quantum_signatures
        proof_key = Factory.dpop_jwk("ML-DSA-44")
        jkt = Factory.dpop_jkt(proof_key)
        token = Factory.access_token(classical_config, dpop_jkt: jkt, scopes: [@scope])
        {proof, ^jkt} = Factory.dpop_proof(token, jwk: proof_key, post_quantum: true)

        conn =
          :post
          |> conn("/mcp")
          |> put_req_header("authorization", "DPoP " <> token)
          |> put_req_header("dpop", proof)
          |> ProtectResource.call(protection(classical_config, replay_check: DPoPReplay.callback()))

        assert conn.halted
        assert conn.status == 401
        assert JSON.decode!(conn.resp_body)["error"] == "invalid_dpop_proof"
        assert Telemetry.outcome(conn) == :invalid_dpop_proof

        # Classical P-256 DPoP still succeeds on the same default config.
        classical_key = Factory.dpop_jwk()
        classical_jkt = Factory.dpop_jkt(classical_key)
        classical_token = Factory.access_token(classical_config, dpop_jkt: classical_jkt, scopes: [@scope])
        {classical_proof, ^classical_jkt} = Factory.dpop_proof(classical_token, jwk: classical_key)

        ok_conn =
          :post
          |> conn("/mcp")
          |> put_req_header("authorization", "DPoP " <> classical_token)
          |> put_req_header("dpop", classical_proof)
          |> ProtectResource.call(protection(classical_config, replay_check: DPoPReplay.callback()))

        refute ok_conn.halted
        assert ok_conn.assigns.attesto_mcp_sender.binding == :dpop
      end)
    end
  end

  describe "rotation overlap with dedicated access_token_keystore" do
    test "accepts both RS256 and ML-DSA tokens during Phase 2 Static verification_jwks overlap", %{
      generated: generated
    } do
      with_mldsa_key(generated, fn mldsa_private_jwk ->
        # Mint an ML-DSA token from the incoming key before installing classical Static with overlap.
        mldsa_signer = install_config(mldsa_private_jwk, true)
        mldsa_token = mint!(mldsa_signer)
        mldsa_public_jwk = Key.public_map(mldsa_private_jwk)

        overlap_classical = Factory.config(verification_jwks: [mldsa_public_jwk])
        overlap_opt_in = %{overlap_classical | post_quantum_signatures: true}

        rs256_token = Factory.access_token(overlap_classical, scopes: [@scope])
        assert token_header(rs256_token)["alg"] == "RS256"
        assert token_header(mldsa_token)["alg"] == "ML-DSA-44"

        # Before opt-in: RS256 accepted, ML-DSA refused despite being in verification_jwks.
        classical_opts = protection(overlap_classical, [])

        refute :post
               |> conn("/mcp")
               |> put_req_header("authorization", "Bearer " <> rs256_token)
               |> ProtectResource.call(classical_opts)
               |> Map.fetch!(:halted)

        refused =
          :post
          |> conn("/mcp")
          |> put_req_header("authorization", "Bearer " <> mldsa_token)
          |> ProtectResource.call(classical_opts)

        assert refused.halted
        assert refused.status == 401

        # After opt-in: both RS256 and ML-DSA verify against Static.
        opt_in_opts = protection(overlap_opt_in, [])

        refute :post
               |> conn("/mcp")
               |> put_req_header("authorization", "Bearer " <> rs256_token)
               |> ProtectResource.call(opt_in_opts)
               |> Map.fetch!(:halted)

        accepted =
          :post
          |> conn("/mcp")
          |> put_req_header("authorization", "Bearer " <> mldsa_token)
          |> ProtectResource.call(opt_in_opts)

        refute accepted.halted
        assert accepted.assigns.attesto_mcp_claims["sub"] == "usr_pq"
      end)
    end

    test "accepts both RS256 and ML-DSA-65 access tokens across cutover while keeping the general keystore classical" do
      case MLDSA.generate_key("ML-DSA-65") do
        {:ok, mldsa_private_jwk} ->
          classical_pem = JOSE.JWK.generate_key({:rsa, 2048}) |> JOSE.JWK.to_pem() |> elem(1)
          mldsa_public_jwk = Key.public_map(mldsa_private_jwk)

          # Phase 1/2: classical signer with incoming ML-DSA key published in Static.
          Application.put_env(:attesto, Static,
            signing_pem: classical_pem,
            verification_jwks: [mldsa_public_jwk]
          )

          pre_cutover_classical =
            Config.new(
              issuer: "https://auth.example.com",
              audience: @audience,
              keystore: Static,
              principal_kinds: principal_kinds()
            )

          in_flight_rs256 = mint!(pre_cutover_classical)
          assert token_header(in_flight_rs256)["alg"] == "RS256"

          # Phase 3: cut access tokens over to StaticAKP while retaining classical verification.
          Application.put_env(:attesto, StaticAKP,
            signing_jwk: mldsa_private_jwk,
            verification_jwks: [mldsa_public_jwk],
            verification_pems: [classical_pem]
          )

          cutover_opt_in =
            Config.new(
              issuer: "https://auth.example.com",
              audience: @audience,
              keystore: Static,
              access_token_keystore: StaticAKP,
              post_quantum_signatures: true,
              principal_kinds: principal_kinds()
            )

          cutover_classical = %{cutover_opt_in | post_quantum_signatures: false}

          assert JWS.current_signing_context(cutover_opt_in.keystore).alg == "RS256"
          assert JWS.current_signing_context(Config.access_token_keystore(cutover_opt_in)).alg == "ML-DSA-65"

          mldsa_token = mint!(cutover_opt_in)
          assert token_header(mldsa_token)["alg"] == "ML-DSA-65"

          # Opted-in ProtectResource accepts both ML-DSA-65 and in-flight RS256.
          opt_in_opts = protection(cutover_opt_in, [])

          mldsa_conn =
            :post
            |> conn("/mcp")
            |> put_req_header("authorization", "Bearer " <> mldsa_token)
            |> ProtectResource.call(opt_in_opts)

          refute mldsa_conn.halted
          assert mldsa_conn.assigns.attesto_mcp_claims["sub"] == "usr_pq"

          rs256_conn =
            :post
            |> conn("/mcp")
            |> put_req_header("authorization", "Bearer " <> in_flight_rs256)
            |> ProtectResource.call(opt_in_opts)

          refute rs256_conn.halted
          assert rs256_conn.assigns.attesto_mcp_claims["sub"] == "usr_pq"

          # Classical-default ProtectResource still accepts RS256 and refuses ML-DSA-65.
          classical_opts = protection(cutover_classical, [])

          rs256_default =
            :post
            |> conn("/mcp")
            |> put_req_header("authorization", "Bearer " <> in_flight_rs256)
            |> ProtectResource.call(classical_opts)

          refute rs256_default.halted

          mldsa_refused =
            :post
            |> conn("/mcp")
            |> put_req_header("authorization", "Bearer " <> mldsa_token)
            |> ProtectResource.call(classical_opts)

          assert mldsa_refused.halted
          assert mldsa_refused.status == 401

        {:error, reason} ->
          assert reason in [:generation_failed, :unsupported]
      end
    end
  end

  describe "per-mount :post_quantum_signatures plug option" do
    test "enables ML-DSA verification per mount without mutating a shared classical config", %{generated: generated} do
      with_mldsa_key(generated, fn private_jwk ->
        token = private_jwk |> install_config(true) |> mint!()
        shared_classical = install_config(private_jwk, false)

        # Opt in on one mount via an MFA config callback (compile-time safe).
        pq_mount =
          protection({__MODULE__, :identity_config, [shared_classical]},
            post_quantum_signatures: true
          )

        assert Macro.escape(pq_mount)

        # Sibling mount sharing the same config without opt-in stays classical.
        classical_mount = protection({__MODULE__, :identity_config, [shared_classical]}, [])

        pq_conn =
          :post
          |> conn("/mcp")
          |> put_req_header("authorization", "Bearer " <> token)
          |> ProtectResource.call(pq_mount)

        refute pq_conn.halted
        assert pq_conn.assigns.attesto_mcp_claims["sub"] == "usr_pq"

        classical_conn =
          :post
          |> conn("/mcp")
          |> put_req_header("authorization", "Bearer " <> token)
          |> ProtectResource.call(classical_mount)

        assert classical_conn.halted
        assert classical_conn.status == 401
        refute shared_classical.post_quantum_signatures
      end)
    end

    test "can pin a mount to classical verification even when the shared config opts in", %{generated: generated} do
      with_mldsa_key(generated, fn private_jwk ->
        shared_pq = install_config(private_jwk, true)
        token = mint!(shared_pq)

        classical_only =
          protection(shared_pq, post_quantum_signatures: false)

        conn =
          :post
          |> conn("/mcp")
          |> put_req_header("authorization", "Bearer " <> token)
          |> ProtectResource.call(classical_only)

        assert conn.halted
        assert conn.status == 401
        assert shared_pq.post_quantum_signatures
      end)
    end

    test "supports two-phase ProtectResource.prepare/1 with ML-DSA tokens", %{generated: generated} do
      with_mldsa_key(generated, fn private_jwk ->
        token = private_jwk |> install_config(true) |> mint!()
        shared_classical = install_config(private_jwk, false)

        prepared =
          ProtectResource.prepare(
            config: {__MODULE__, :identity_config, [shared_classical]},
            resource_audience: @audience,
            resource_path: "/mcp",
            base_url: "https://mcp.example.com",
            post_quantum_signatures: true
          )

        assert Macro.escape(prepared)

        authed =
          :post
          |> conn("/mcp")
          |> put_req_header("authorization", "Bearer " <> token)
          |> ProtectResource.authenticate(prepared)

        refute authed.halted

        allowed = ProtectResource.authorize(authed, prepared, [@scope])
        refute allowed.halted

        forbidden = ProtectResource.authorize(authed, prepared, [Scopes.resources_read()])
        assert forbidden.halted
        assert forbidden.status == 403
      end)
    end

    test "init/1 with :post_quantum_signatures is escape-safe and rejects invalid values" do
      compile_opts = [
        config: &Factory.config/0,
        resource_audience: :resource,
        resource_path: "/mcp",
        base_url: "https://mcp.example.com",
        scopes: [@scope],
        post_quantum_signatures: true
      ]

      assert compile_opts |> ProtectResource.init() |> Macro.escape()
      assert compile_opts |> Keyword.delete(:scopes) |> Authenticate.init() |> Macro.escape()

      config = Factory.config()

      for invalid <- [:enabled, "true", nil, 1] do
        assert_raise ArgumentError, ~r/:post_quantum_signatures must be a boolean/, fn ->
          ProtectResource.init(
            config: config,
            resource_audience: @audience,
            scopes: [@scope],
            post_quantum_signatures: invalid
          )
        end
      end

      assert_raise ArgumentError, ~r/:post_quantum_signatures requires :config/, fn ->
        Authenticate.init(
          resource_audience: @audience,
          post_quantum_signatures: true
        )
      end

      assert_raise ArgumentError, ~r/:post_quantum_signatures requires :config/, fn ->
        Authenticate.init(
          config: %{custom: true},
          resource_audience: @audience,
          post_quantum_signatures: true
        )
      end

      bad_callback_opts =
        Authenticate.init(
          config: {__MODULE__, :identity_config, [%{custom: true}]},
          resource_audience: @audience,
          post_quantum_signatures: true
        )

      assert_raise ArgumentError, ~r/resolve to an %Attesto.Config\{\}/, fn ->
        :post
        |> conn("/mcp")
        |> Authenticate.call(bad_callback_opts)
      end
    end
  end

  describe "security refusal paths with post_quantum_signatures enabled" do
    test "rejects untrusted ML-DSA keys, wrong audiences, and missing scopes", %{generated: generated} do
      with_mldsa_key(generated, fn trusted_jwk ->
        {:ok, untrusted_jwk} = MLDSA.generate_key("ML-DSA-44")

        # Mint under untrusted key first, then install trusted key for verification.
        untrusted_config = install_config(untrusted_jwk, true)
        untrusted_token = mint!(untrusted_config)

        trusted_config = install_config(trusted_jwk, true)
        opts = protection(trusted_config, [])

        untrusted_conn =
          :post
          |> conn("/mcp")
          |> put_req_header("authorization", "Bearer " <> untrusted_token)
          |> ProtectResource.call(opts)

        assert untrusted_conn.halted
        assert untrusted_conn.status == 401
        assert Telemetry.outcome(untrusted_conn) == :invalid_token

        wrong_aud_token = mint!(trusted_config, audience: "https://other.example.com/mcp")

        wrong_aud_conn =
          :post
          |> conn("/mcp")
          |> put_req_header("authorization", "Bearer " <> wrong_aud_token)
          |> ProtectResource.call(opts)

        assert wrong_aud_conn.halted
        assert wrong_aud_conn.status == 401
        assert Telemetry.outcome(wrong_aud_conn) == :invalid_audience

        wrong_scope_token = mint!(trusted_config, scopes: [Scopes.resources_read()])

        wrong_scope_conn =
          :post
          |> conn("/mcp")
          |> put_req_header("authorization", "Bearer " <> wrong_scope_token)
          |> ProtectResource.call(opts)

        assert wrong_scope_conn.halted
        assert wrong_scope_conn.status == 403
        assert Telemetry.outcome(wrong_scope_conn) == :insufficient_scope
      end)
    end

    test "rejects ML-DSA DPoP replay, mismatched proof keys, and Bearer downgrade", %{generated: generated} do
      with_mldsa_key(generated, fn private_jwk ->
        config = install_config(private_jwk, true)
        proof_key = Factory.dpop_jwk("ML-DSA-44")
        other_proof_key = Factory.dpop_jwk("ML-DSA-44")
        jkt = Factory.dpop_jkt(proof_key)
        token = mint!(config, dpop_jkt: jkt)
        {proof, ^jkt} = Factory.dpop_proof(token, jwk: proof_key, post_quantum: true)
        {wrong_proof, _other_jkt} = Factory.dpop_proof(token, jwk: other_proof_key, post_quantum: true)

        opts = protection(config, replay_check: DPoPReplay.callback())

        # Bearer downgrade rejected.
        downgrade =
          :post
          |> conn("/mcp")
          |> put_req_header("authorization", "Bearer " <> token)
          |> ProtectResource.call(opts)

        assert downgrade.halted
        assert downgrade.status == 401
        assert Telemetry.outcome(downgrade) == :sender_constraint_mismatch

        # Wrong ML-DSA proof key rejected.
        mismatch =
          :post
          |> conn("/mcp")
          |> put_req_header("authorization", "DPoP " <> token)
          |> put_req_header("dpop", wrong_proof)
          |> ProtectResource.call(opts)

        assert mismatch.halted
        assert mismatch.status == 401
        assert Telemetry.outcome(mismatch) == :sender_constraint_mismatch

        # First valid request accepted; replay of the same ML-DSA proof rejected.
        first =
          :post
          |> conn("/mcp")
          |> put_req_header("authorization", "DPoP " <> token)
          |> put_req_header("dpop", proof)
          |> ProtectResource.call(opts)

        refute first.halted

        replayed =
          :post
          |> conn("/mcp")
          |> put_req_header("authorization", "DPoP " <> token)
          |> put_req_header("dpop", proof)
          |> ProtectResource.call(opts)

        assert replayed.halted
        assert replayed.status == 401
        assert Telemetry.outcome(replayed) == :dpop_replay
      end)
    end
  end

  describe "test helpers and protected-resource metadata" do
    test "Factory and DPoPAssertions drive ML-DSA access tokens and ML-DSA DPoP proofs end to end", %{
      generated: generated
    } do
      with_mldsa_key(generated, fn access_token_jwk ->
        proof_key = Factory.dpop_jwk("ML-DSA-44")

        config =
          Factory.config(
            access_token_jwk: access_token_jwk,
            post_quantum_signatures: true
          )

        assert config.keystore == Static
        assert config.access_token_keystore == StaticAKP
        assert config.post_quantum_signatures

        token = Factory.access_token(config, scopes: [@scope])
        assert token_header(token)["alg"] == "ML-DSA-44"

        # Proof builder still requires explicit post_quantum: true for ML-DSA keys.
        assert_raise ArgumentError, ~r/unsupported_alg/, fn ->
          Factory.dpop_proof(token, jwk: proof_key)
        end

        opts = protection(config, replay_check: DPoPReplay.callback())
        plug = fn conn -> ProtectResource.call(conn, opts) end

        rejected = assert_dpop_bound_bearer_rejected(plug, config, jwk: proof_key, scopes: [@scope])
        assert rejected.status == 401

        accepted =
          assert_dpop_proof_accepted(plug, config,
            jwk: proof_key,
            post_quantum: true,
            scopes: [@scope]
          )

        assert accepted.assigns.attesto_mcp_sender.binding == :dpop
        assert accepted.assigns.attesto_mcp_sender.jkt == Factory.dpop_jkt(proof_key)
      end)
    end

    test "protected-resource metadata keeps classical DPoP algorithms by default and allows explicit ML-DSA opt-in" do
      config = Factory.config(post_quantum_signatures: true)

      default_metadata =
        Metadata.protected_resource(conn(:get, "/"), "/mcp",
          config: config,
          base_url: "https://mcp.example.com"
        )

      refute Enum.any?(default_metadata["dpop_signing_alg_values_supported"], &String.starts_with?(&1, "ML-DSA-"))
      assert "ES256" in default_metadata["dpop_signing_alg_values_supported"]

      opted_in_metadata =
        Metadata.protected_resource(conn(:get, "/"), "/mcp",
          config: config,
          base_url: "https://mcp.example.com",
          dpop_signing_alg_values_supported: DPoP.allowed_algs(post_quantum: true)
        )

      for alg <- MLDSA.supported_algorithms() do
        assert alg in opted_in_metadata["dpop_signing_alg_values_supported"]
      end
    end
  end

  def identity_config(config), do: config

  defp with_mldsa_key({:ok, private_jwk}, fun), do: fun.(private_jwk)

  defp with_mldsa_key({:error, reason}, _fun) do
    assert reason in [:generation_failed, :unsupported]
  end

  defp install_config(private_jwk, true) do
    Application.put_env(:attesto, StaticAKP,
      signing_jwk: private_jwk,
      verification_jwks: [Key.public_map(private_jwk)]
    )

    Config.new(
      issuer: "https://auth.example.com",
      audience: @audience,
      keystore: StaticAKP,
      post_quantum_signatures: true,
      principal_kinds: principal_kinds()
    )
  end

  defp install_config(private_jwk, false) do
    classical_pem = JOSE.JWK.generate_key({:rsa, 2048}) |> JOSE.JWK.to_pem() |> elem(1)

    Application.put_env(:attesto, Static,
      signing_pem: classical_pem,
      verification_jwks: [Key.public_map(private_jwk)]
    )

    Config.new(
      issuer: "https://auth.example.com",
      audience: @audience,
      keystore: Static,
      post_quantum_signatures: false,
      principal_kinds: principal_kinds()
    )
  end

  defp principal_kinds do
    [PrincipalKind.new("user", "usr_", required_claims: [{"client_id", :non_empty_string}])]
  end

  defp mint!(config, opts \\ []) do
    {scopes, mint_opts} = Keyword.pop(opts, :scopes, [@scope])

    principal = %{
      claims: %{"client_id" => "client-pq"},
      kind: "user",
      scopes: scopes,
      sub: "usr_pq"
    }

    {:ok, %{access_token: token}} = Token.mint(config, principal, mint_opts)
    token
  end

  defp protection(config, extra) do
    [
      config: config,
      resource_audience: @audience,
      resource_path: "/mcp",
      base_url: "https://mcp.example.com",
      scopes: [@scope]
    ]
    |> Keyword.merge(extra)
    |> ProtectResource.init()
  end

  defp token_header(token) do
    [encoded | _rest] = String.split(token, ".")
    encoded |> Base.url_decode64!(padding: false) |> JSON.decode!()
  end

  defp restore_env(key, {:ok, config}), do: Application.put_env(:attesto, key, config)
  defp restore_env(key, :error), do: Application.delete_env(:attesto, key)
end
