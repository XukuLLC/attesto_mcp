defmodule AttestoMCP.Test.Factory do
  @moduledoc """
  Test fixtures for exercising a host MCP server's Attesto pipeline.

  This factory mints access tokens and DPoP proofs for host application test
  suites, including the shipped `AttestoMCP.Test.DPoPAssertions` helpers. It is
  built entirely on Attesto's published API (`Attesto.Test.DPoP`,
  `Attesto.Token.mint/3`, `Attesto.PrincipalKind.new/3`,
  `Attesto.Config.new/1`, `Attesto.Keystore.Static`,
  `Attesto.Keystore.StaticAKP`) plus JOSE, so it has no dependency on any
  Attesto-internal test scaffolding.

  The module is shipped for downstream ExUnit test suites. `config/1`
  registers an `ExUnit.Callbacks.on_exit/1` cleanup and must be called from
  an ExUnit test process configured with `async: false`, because
  `Attesto.Keystore.Static` and `Attesto.Keystore.StaticAKP` use
  process-global application configuration.

      defmodule MyApp.MCPAuthTest do
        use ExUnit.Case
        import AttestoMCP.Test.DPoPAssertions

        setup do
          %{config: AttestoMCP.Test.Factory.config()}
        end
      end
  """

  alias Attesto.Key
  alias Attesto.Keystore.Static
  alias Attesto.Keystore.StaticAKP
  alias Attesto.MLDSA
  alias Attesto.Test.DPoP, as: TestDPoP
  alias Attesto.Token
  alias AttestoMCP.Plug.Authenticate

  @issuer "https://auth.example.com"
  @audience "https://mcp.example.com/mcp"
  @subject "usr_123"

  @doc """
  Build an `Attesto.Config` backed by an in-memory `Attesto.Keystore.Static`.

  The signing key is registered into the `:attesto` application environment and
  the previous value is restored via `ExUnit.Callbacks.on_exit/1`, so each test
  gets an isolated keystore. Call this only from a test using `async: false`.

  Options:

    * `:post_quantum_signatures` - opt the returned `Attesto.Config` into
      RFC 9964 ML-DSA access-token and DPoP verification (default `false`).
    * `:access_token_keystore` - optional dedicated access-token keystore
      module. Mutually exclusive with `:access_token_jwk` unless set to
      `Attesto.Keystore.StaticAKP`.
    * `:access_token_jwk` - an RFC 9964 private AKP JWK (for example from
      `Attesto.MLDSA.generate_key/2` or `dpop_jwk("ML-DSA-65")`). Configures
      `Attesto.Keystore.StaticAKP` as the dedicated `:access_token_keystore`
      while keeping `Attesto.Keystore.Static` classical, and restores
      `StaticAKP`'s application environment on test exit. Requires
      `post_quantum_signatures: true`, matching Attesto's fail-closed
      access-token signing policy.
    * `:verification_jwks` - optional list of public JWK maps added to
      `StaticAKP` when `:access_token_jwk` is set (defaulting to the public
      half of `:access_token_jwk`), or to `Static` otherwise for classical +
      ML-DSA verification overlap tests.
    * `:verification_pems` - optional list of PEM strings added to `StaticAKP`
      when `:access_token_jwk` is set, or to `Static` otherwise, for rotation
      overlap tests.
  """
  @spec config(keyword()) :: Attesto.Config.t()
  def config(opts \\ []) when is_list(opts) do
    access_token_jwk = validate_access_token_jwk!(opts)
    access_token_keystore = resolve_access_token_keystore!(opts, access_token_jwk)
    validate_post_quantum_signing_policy!(access_token_keystore, opts)
    previous_static = Application.fetch_env(:attesto, Static)
    previous_akp = if access_token_jwk, do: Application.fetch_env(:attesto, StaticAKP)

    ExUnit.Callbacks.on_exit(fn ->
      restore_env(Static, previous_static)
      if access_token_jwk, do: restore_env(StaticAKP, previous_akp)
    end)

    put_static_env(opts, access_token_jwk)
    if access_token_jwk, do: put_static_akp_env(access_token_jwk, opts)

    Attesto.Config.new(
      issuer: @issuer,
      audience: @audience,
      keystore: Static,
      access_token_keystore: access_token_keystore,
      post_quantum_signatures: Keyword.get(opts, :post_quantum_signatures, false),
      principal_kinds: [
        Attesto.PrincipalKind.new("user", "usr_", required_claims: [{"client_id", :non_empty_string}])
      ]
    )
  end

  @doc """
  Mint a signed access token for `config`.

  Options:

    * `:scopes` - scopes granted to the token (default `[AttestoMCP.Scopes.tools_call()]`).
    * `:audience` - scalar or array-valued `aud` claim override. Attesto
      deduplicates the array and collapses a single remaining member to a
      scalar when minting.
    * `:dpop_jkt` - JWK thumbprint to bind the token to (RFC 9449 `cnf.jkt`).
    * `:mtls_cert_thumbprint` - certificate thumbprint to bind the token to (RFC 8705).
  """
  @spec access_token(Attesto.Config.t(), keyword()) :: String.t()
  def access_token(config, opts \\ []) do
    principal = %{
      claims: %{"client_id" => "client-1"},
      kind: "user",
      scopes: Keyword.get(opts, :scopes, [AttestoMCP.Scopes.tools_call()]),
      sub: @subject
    }

    {:ok, token} =
      Token.mint(
        config,
        principal,
        Keyword.take(opts, [:audience, :dpop_jkt, :mtls_cert_thumbprint, :acr, :auth_time])
      )

    token.access_token
  end

  @doc """
  Build a DPoP proof JWT bound to `access_token` and return `{proof, jkt}`.

  `jkt` is the RFC 7638 thumbprint of the proof key, suitable for passing as
  `:dpop_jkt` to `access_token/2`. Options:

    * `:jwk` - reuse a specific key (default a fresh P-256 key).
    * `:htm` - the proof `htm` claim (default `"POST"`).
    * `:htu` - the proof `htu` claim (default the factory audience).
    * `:post_quantum` - set `true` for an RFC 9964 AKP proof key.
  """
  @spec dpop_proof(String.t(), keyword()) :: {String.t(), String.t()}
  def dpop_proof(access_token, opts \\ []) do
    jwk = Keyword.get_lazy(opts, :jwk, &TestDPoP.generate_key/0)

    proof =
      TestDPoP.proof(
        jwk,
        Keyword.get(opts, :htm, "POST"),
        Keyword.get(opts, :htu, @audience),
        access_token: access_token,
        now: Keyword.get_lazy(opts, :now, &DateTime.utc_now/0),
        jti: Keyword.get_lazy(opts, :jti, fn -> "proof-" <> Integer.to_string(System.unique_integer([:positive])) end),
        allow_http: Keyword.get(opts, :allow_http, false),
        post_quantum: Keyword.get(opts, :post_quantum, false)
      )

    {proof, dpop_jkt(jwk)}
  end

  @doc "Generate a fresh DPoP proof key; pass an RFC 9964 algorithm string for ML-DSA."
  @spec dpop_jwk(term()) :: JOSE.JWK.t() | map()
  def dpop_jwk(spec \\ {:ec, "P-256"}), do: TestDPoP.generate_key(spec)

  @doc "Return the RFC 7638 thumbprint for a DPoP proof key."
  @spec dpop_jkt(JOSE.JWK.t() | map()) :: String.t()
  def dpop_jkt(jwk), do: Attesto.DPoP.compute_jkt(Key.public_map(jwk))

  @doc "Build a self-signed certificate (DER) for exercising mTLS sender constraints."
  @spec self_signed_cert_der() :: binary()
  def self_signed_cert_der do
    %{cert: der} =
      :public_key.pkix_test_root_cert(~c"attesto-mcp-test",
        key: {:namedCurve, :secp256r1},
        digest: :sha256
      )

    der
  end

  @doc "The audience the factory mints tokens for, usable as the request `htu`."
  @spec htu() :: String.t()
  def htu, do: @audience

  @doc false
  @spec htu(Plug.Conn.t()) :: String.t()
  def htu(_conn), do: @audience

  @doc """
  Run the authentication plug with the factory request URI and audience.

  Unless `:resource_audience` or `:trusted_audiences` is supplied, the explicit
  test audience is `#{@audience}`. It does not follow `config.audience` or the
  request Host. Pass an audience policy when testing another resource.
  """
  @spec authenticate(Plug.Conn.t(), Attesto.Config.t(), keyword()) :: Plug.Conn.t()
  def authenticate(conn, config, opts \\ []) do
    opts = Keyword.merge([config: config, htu: &__MODULE__.htu/1], opts)

    opts =
      if Keyword.has_key?(opts, :trusted_audiences),
        do: opts,
        else: Keyword.put_new(opts, :resource_audience, @audience)

    Authenticate.call(conn, Authenticate.init(opts))
  end

  @doc false
  @spec form_post(map()) :: Plug.Conn.t()
  def form_post(params) do
    :post
    |> Plug.Test.conn("/mcp", params)
    |> Plug.Conn.put_req_header("content-type", "application/x-www-form-urlencoded")
  end

  defp signing_pem do
    JOSE.JWK.generate_key({:rsa, 2048}) |> JOSE.JWK.to_pem() |> elem(1)
  end

  defp validate_access_token_jwk!(opts) do
    case Keyword.get(opts, :access_token_jwk) do
      nil ->
        nil

      jwk when is_map(jwk) ->
        case MLDSA.private_jwk(jwk) do
          {:ok, private_jwk} ->
            private_jwk

          {:error, _reason} ->
            raise ArgumentError, ":access_token_jwk must be a private RFC 9964 AKP JWK"
        end

      _other ->
        raise ArgumentError, ":access_token_jwk must be a private RFC 9964 AKP JWK"
    end
  end

  defp resolve_access_token_keystore!(opts, nil), do: Keyword.get(opts, :access_token_keystore)

  defp resolve_access_token_keystore!(opts, _access_token_jwk) do
    case Keyword.get(opts, :access_token_keystore) do
      keystore when keystore in [nil, StaticAKP] ->
        StaticAKP

      other ->
        raise ArgumentError,
              ":access_token_jwk configures Attesto.Keystore.StaticAKP and cannot be combined with " <>
                "access_token_keystore: #{inspect(other)}"
    end
  end

  defp put_static_env(opts, nil) do
    env =
      [signing_pem: signing_pem()]
      |> maybe_put_opt(:verification_pems, Keyword.get(opts, :verification_pems))
      |> maybe_put_opt(:verification_jwks, Keyword.get(opts, :verification_jwks))

    Application.put_env(:attesto, Static, env)
  end

  defp put_static_env(_opts, _access_token_jwk) do
    Application.put_env(:attesto, Static, signing_pem: signing_pem())
  end

  defp put_static_akp_env(private_jwk, opts) do
    env =
      [
        signing_jwk: private_jwk,
        verification_jwks: Keyword.get(opts, :verification_jwks, [Key.public_map(private_jwk)])
      ]
      |> maybe_put_opt(:verification_pems, Keyword.get(opts, :verification_pems))

    Application.put_env(:attesto, StaticAKP, env)
  end

  defp maybe_put_opt(env, _key, nil), do: env
  defp maybe_put_opt(env, key, value), do: Keyword.put(env, key, value)

  defp restore_env(key, {:ok, config}), do: Application.put_env(:attesto, key, config)
  defp restore_env(key, :error), do: Application.delete_env(:attesto, key)

  defp validate_post_quantum_signing_policy!(StaticAKP, opts) do
    if Keyword.get(opts, :post_quantum_signatures, false) != true do
      raise ArgumentError,
            "AttestoMCP.Test.Factory :access_token_jwk or StaticAKP access-token keystore " <>
              "requires post_quantum_signatures: true"
    end
  end

  defp validate_post_quantum_signing_policy!(_keystore, _opts), do: :ok
end
