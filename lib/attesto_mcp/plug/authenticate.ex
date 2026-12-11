defmodule AttestoMCP.Plug.Authenticate do
  @moduledoc """
  Authenticate a protected MCP endpoint with Attesto.

  This plug delegates token, DPoP, and mTLS verification to
  `Attesto.Plug.Authenticate`, then assigns MCP-friendly auth context for the
  host server.

  Defaults:

    * `:claims_key` - `:attesto_mcp_claims`
    * `:scopes_key` - `:attesto_mcp_scopes`
    * `:sender_key` - `:attesto_mcp_sender`
    * `:principal_key` - `:attesto_mcp_principal`
    * `:context_key` - `:attesto_context`

  Alongside the MCP-specific assigns above, the plug also assigns a single
  protocol-shaped context map under `:context_key` (default `:attesto_context`),
  identical in shape to the one `AttestoPhoenix.Plug.Authenticate` assigns:
  `%{subject, client_id, scope (list), claims, cnf, principal}`. This is the
  canonical cross-plug auth context; `AttestoMCP.Anubis.put_auth/1` projects it
  into the Anubis frame regardless of which authenticator ran.

  Options accepted by `Attesto.Plug.Authenticate`, including `:config`,
  `:replay_check`, `:nonce_check`, `:nonce_issue`, `:cert_der`,
  `:trusted_audiences`, `:htu`, `:credential_from_conn`, `:bearer_methods`,
  `:dpop_algs`, `:dpop_bound_access_tokens_required`, `:send_error`,
  `:www_authenticate`, and `:no_store`, are passed through.
  `:origin` is this plug's own option (see below) and is not passed to core
  as core's `:origin`; a pinned origin reaches core as the DPoP `:htu`.

  An explicit audience policy is required at initialization: configure
  `:resource_audience` or `:trusted_audiences`. Publishing RFC 9728 metadata,
  pinning an origin, or setting `config.audience` alone does not select this
  policy. Neither `nil` nor `false` is an audience decision. Prefer
  `resource_audience: :resource` with a pinned origin and resource path.

  MCP defaults to `bearer_methods: [:header]`, matching protected-resource
  metadata that advertises `bearer_methods_supported: ["header"]`. A host that
  genuinely needs RFC 6750 §2.2 form-body tokens can opt in with
  `bearer_methods: [:header, :body]`, but body credentials are easier to leak
  through logs, caches, retries, and replay tooling than an `Authorization`
  header.

  Every call is wrapped in the `[:attesto_mcp, :authenticate]` telemetry
  span described in `AttestoMCP.Telemetry`, whose `:stop` event names the
  outcome, and the outcome is recorded on the connection for
  `AttestoMCP.Telemetry.outcome/1`. The `:send_error` hook a host supplies
  still renders every refusal; it is called through that recording step.

  Additional options:

    * `:resource_audience` - confines the token to this protected resource.
      Use `:resource` to derive the identifier from `:resource_path`, or pass a
      literal identifier / `(conn -> identifier)` / MFA callback. The resolved
      identifier becomes Attesto core's complete `:trusted_audiences` list, so
      a scalar `aud` must equal it and every member of an array-valued `aud`
      must equal it. `:resource_audience` and `:trusted_audiences` are mutually
      exclusive; configuring both raises rather than silently weakening either
      policy. A callback must return a valid identifier; `nil` or another
      malformed result fails authentication and never disables confinement.
      The `:resource` form requires a valid pinned `:base_url` or `:origin` at
      initialization so the request `Host` cannot choose the audience.
    * `:trusted_audiences` - deliberate alternative to `:resource_audience`:
      a non-empty list of non-empty audience identifiers, or a one-arity
      resolver returning that list. This replaces `config.audience`; every
      member of a token's audience array must be trusted. The resolver follows
      `Attesto.Token.verify/3`'s contract: use verified claims to select trusted
      configuration, never trust `aud` itself or perform side effects. Invalid
      results fail authentication. Audience and origin callbacks must use
      trusted configuration, never an unchecked request `Host`.
    * `:principal` - optional callback (`(claims, sender -> ...)` or
      `{module, fun}` / `{module, fun, extra_args}`) that receives verified
      claims and sender context, returning `{:ok, principal}` or
      `{:error, reason}`. The exact result
      `{:error, {:temporarily_unavailable, reason}}` answers 503 with outcome
      `:principal_unavailable`, no challenge, and no `Retry-After`. The reason
      is discarded. Other rejected results answer 401. An exception the
      callback raises reaches the host's error handling.
      For `{module, fun, extra_args}` callbacks (`:principal`,
      `:resource_audience`, `:resource_metadata_url`), `AttestoMCP.Auth.invoke/2`
      **appends** `extra_args` after the per-call arguments
      (`apply(module, fun, call_args ++ extra_args)`).
    * `:resource_metadata_url` - URL string, `(conn -> url)` callback, or
      `{module, fun}` / `{module, fun, args}` tuple that appends an RFC 9728
      `resource_metadata` auth-param to `WWW-Authenticate` challenges unless a
      custom `:www_authenticate` callback is already supplied. This is a total
      override: it takes precedence over `:base_url`/`:origin`, and a `(conn ->
      url)` form that derives from the connection bypasses origin pinning - pin
      via `:base_url`/`:origin` (which the default derivation honors) rather than
      a conn-deriving `:resource_metadata_url` callback behind a proxy. A custom
      `:www_authenticate` callback replaces challenge handling entirely, so it
      must append its own `resource_metadata` if wanted. Literal URLs are
      validated at initialization. Invalid callback results are omitted and
      logged once without including the invalid value.
    * `:challenge_scopes` - a list of RFC 6749 §3.3 scope tokens or a callback
      as in `Attesto.Plug.OAuthError.unauthorized/4`. A non-empty list adds
      one `scope` parameter to the built-in 401 challenge (RFC 6750 §3).
      Defaults to `[]`. A custom `:www_authenticate` replaces challenge
      handling entirely and receives no `scope` from this option.
    * `:resource_path` - MCP endpoint path used to derive
      `:resource_metadata_url`. Its origin is resolved by
      `AttestoMCP.Metadata.resolve_origin/2`, so a pinned origin applies.
    * `:base_url` / `:origin` - the external origin clients address this
      resource by (a `String.t()`, a `(conn -> url)` callback, or a
      `{module, fun}` / `{module, fun, args}` tuple). It pins the origin of the
      derived `resource_metadata` challenge URL, the `resource_audience:
      :resource` identifier, and the DPoP target URI (see below), instead of
      deriving them from the request connection. Use it behind a
      TLS-terminating proxy and on any server that answers more than one
      `Host`. When omitted, the live request origin is used only for discovery
      and Bearer-only mounts. This origin is the resource server's own; it is
      independent of the `:config` issuer (the authorization server). Mandatory
      when `resource_audience: :resource` is enabled, and one of `:base_url`,
      `:origin`, `:htu`, or `allow_dynamic_origin: true` with `:allowed_hosts`
      is required when the mount accepts DPoP.
    * `:allow_dynamic_origin` - set `true` (only alongside `:allowed_hosts`)
      to permit deriving the DPoP target URI from the request `Host` when the
      host matches the explicit `:allowed_hosts` allowlist. Mutually exclusive
      with `:base_url` and `:origin`. Intended for explicitly local multi-host
      development endpoints.
    * `:allowed_hosts` - non-empty list of host or `host:port` strings allowed
      when `allow_dynamic_origin: true` is configured. Requests for any other
      `Host` that pass `Origin` validation are refused with HTTP 401 (`invalid_token`).
    * `:allowed_origins` - additional browser origins accepted on this mount.
      Each entry must be a serialized HTTP(S) origin (RFC 6454 §6.2), with
      a host and optional port. Initialization lowercases the scheme and host
      and removes the default port. Defaults to `[]`.
    * `:post_quantum_signatures` - optional boolean overriding
      `config.post_quantum_signatures` for this mount only. When omitted, the
      value on the resolved `Attesto.Config` governs (default `false`, classical
      only). Setting `true` explicitly permits RFC 9964 ML-DSA access tokens
      verified through `Attesto.Config.access_token_keystore/1` and RFC 9964
      ML-DSA DPoP proofs on this mount; setting `false` keeps this mount
      classical even if a shared `Attesto.Config` opts in. Requires `:config`
      to resolve to an `Attesto.Config` struct. See `guides/post_quantum.md`.
    * `:dpop_algs` - pass-through option forwarded to
      `Attesto.Plug.Authenticate` that narrows the DPoP proof signing
      algorithms accepted by this mount (RFC 9449 §4.3). Only algorithms
      permitted under the mount's effective classical or post-quantum policy
      and listed in `:dpop_algs` are accepted; built-in `WWW-Authenticate`
      DPoP challenges and `:authenticate`-derived RFC 9728 metadata advertise
      the same narrowed list.
    * `:dpop_bound_access_tokens_required` - require DPoP presentation and a
      DPoP-bound access token on this MCP endpoint. Bearer presentation is
      refused before token verification, and built-in DPoP challenges advertise
      the algorithms accepted under the effective classical/post-quantum
      policy. Defaults to `false` and requires DPoP replay protection (or the
      explicit unprotected-replay acknowledgement accepted by core Attesto).
    * `:allow_http` - permit an HTTP `resource_metadata` URL only for a loopback
      development endpoint. HTTPS remains the default.

  ## Origin validation

  The MCP Streamable HTTP transport requires checking the request `Origin`
  before authentication to prevent DNS rebinding. Requests without `Origin`
  continue. A single serialized origin must match the pinned resource origin,
  the request origin in dynamic mode with an allowed host, or `:allowed_origins`.
  When the mount has no pin and dynamic mode is disabled, only
  `:allowed_origins` is trusted. Duplicate headers, `null`, malformed values,
  and unmatched origins receive 403 with `cache-control: no-store`. A host's
  `:send_error` hook receives the `forbidden_origin` error code. The default
  response body is plain text `forbidden origin`.

  ## DPoP target URI

  RFC 9449 §4.3 binds a DPoP proof to the URI of the request it was made for
  (`htu`), so a proof sent to one server cannot be replayed to another. The URI
  a proof must sign is chosen in this order:

    1. an explicit `:htu` callback (`(conn -> uri)`), passed to
       `Attesto.Plug.Authenticate` unchanged;
    2. with `:base_url` or `:origin` pinned, the resolved origin followed by
       `conn.request_path` (`dpop_target_uri/2`). The request's scheme, `Host`
       header, and port are not used. A pinned value with a path prefix
       (`"https://example.com/tools"`) assumes the proxy strips that prefix,
       so the application sees `/mcp` for an external `/tools/mcp`;
    3. with `allow_dynamic_origin: true` and `:allowed_hosts`, requests whose
       `Host` is in `:allowed_hosts` use the request's origin followed by
       `conn.request_path`, and requests for any other `Host` are refused.

  A mount that accepts DPoP (`:replay_check` or
  `dpop_replay_unprotected_acknowledged?: true`) refuses to initialize unless
  one of `:base_url`, `:origin`, `:htu`, or `allow_dynamic_origin: true` with
  `:allowed_hosts` is configured. Malformed `:htu` values raise `ArgumentError`
  at initialization instead of discarding the origin pin. Bearer-only mounts
  are unaffected.

  Pin `:base_url` (or `:origin`) on every endpoint that accepts DPoP-bound
  tokens:

      plug AttestoMCP.Plug.ProtectResource,
        config: &MyApp.Attesto.config/0,
        replay_check: &MyApp.DPoPReplay.check_and_record/2,
        resource_path: "/mcp",
        resource_audience: :resource,
        scopes: [AttestoMCP.Scopes.tools_call()],
        base_url: "https://mcp.example.com"

  Use `:htu` instead when one endpoint answers on several origins, or when a
  proxy rewrites the path in a way a prefix does not describe. Build it from
  configured origins, not from request headers.
  """

  @behaviour Plug

  import Plug.Conn

  alias Attesto.Config
  alias Attesto.Plug.ResourceAuthenticate
  alias Attesto.ResourceContext
  alias Attesto.URI, as: AttestoURI
  alias AttestoMCP.Metadata
  alias AttestoMCP.Telemetry

  @impl Plug
  def init(opts) do
    host = Keyword.get(opts, :send_error)
    allowed_origins = normalize_allowed_origins!(Keyword.get(opts, :allowed_origins, []))

    AttestoMCP.Auth.with_resource_errors(fn ->
      opts
      |> Keyword.delete(:allowed_origins)
      |> apply_post_quantum_signatures_opt()
      |> Keyword.put_new(:claims_key, :attesto_mcp_claims)
      |> Keyword.put_new(:scopes_key, :attesto_mcp_scopes)
      |> Keyword.put_new(:sender_key, :attesto_mcp_sender)
      |> Keyword.put_new(:principal_key, :attesto_mcp_principal)
      |> Keyword.put_new(:bearer_methods, [:header])
      |> Keyword.put(:policy_rejection_send_error, {Telemetry, :send_error, [host, :policy_rejected]})
      |> Keyword.put(:principal_unavailable_send_error, {Telemetry, :send_error, [host, :principal_unavailable]})
      |> Telemetry.wrap_send_error()
      |> ResourceAuthenticate.init()
      |> Keyword.put(:allowed_origins, allowed_origins)
    end)
  end

  @impl Plug
  def call(conn, opts) do
    Telemetry.span(:authenticate, fn ->
      conn = Telemetry.put_outcome(conn, nil)
      conn = if origin_allowed?(conn, opts), do: ResourceAuthenticate.call(conn, opts), else: refuse_origin(conn, opts)
      conn = if conn.halted, do: conn, else: Telemetry.put_outcome(conn, :ok)
      {conn, Telemetry.stop_metadata(conn, Keyword.get(opts, :sender_key, :attesto_mcp_sender))}
    end)
  end

  @doc """
  Checks a request's `Origin` against the origin policy prepared by `init/1`.

  An absent header is accepted. A present header must be a single serialized
  HTTP(S) origin matching the resolved resource origin or a configured
  `:allowed_origins` entry after normalization. Without an origin pin or an
  allowed dynamic Host, only the explicit list can match a present header.
  """
  @spec origin_allowed?(Plug.Conn.t(), keyword()) :: boolean()
  def origin_allowed?(conn, opts) do
    case get_req_header(conn, "origin") do
      [] ->
        true

      [value] ->
        case normalize_origin(value) do
          {:ok, origin} -> origin in Keyword.get(opts, :allowed_origins, []) or origin == resource_origin(conn, opts)
          :error -> false
        end

      _duplicates ->
        false
    end
  end

  defp resource_origin(conn, opts) do
    if Keyword.has_key?(opts, :base_url) or Keyword.has_key?(opts, :origin) or
         (opts[:allow_dynamic_origin] == true and host_allowed?(conn, opts[:allowed_hosts])) do
      with {:ok, origin} <- conn |> Metadata.resolve_origin(opts) |> AttestoURI.origin(), do: origin
    end
  rescue
    _exception -> nil
  catch
    _kind, _reason -> nil
  end

  defp normalize_allowed_origins!(values) when is_integer(length(values)) do
    Enum.map(values, fn value ->
      case normalize_origin(value) do
        {:ok, origin} -> origin
        :error -> raise_invalid_allowed_origins!()
      end
    end)
  end

  defp normalize_allowed_origins!(_values), do: raise_invalid_allowed_origins!()

  defp raise_invalid_allowed_origins! do
    raise ArgumentError, ":allowed_origins must be a list of serialized HTTP(S) origins"
  end

  defp normalize_origin(value) do
    with true <- AttestoURI.origin?(value, allow_http: true),
         {:ok, %URI{path: nil}} <- URI.new(value),
         {:ok, origin} <- AttestoURI.origin(value) do
      {:ok, origin}
    else
      _invalid -> :error
    end
  end

  defp refuse_origin(conn, opts) do
    conn =
      conn
      |> delete_resp_header("www-authenticate")
      |> put_resp_header("cache-control", "no-store")

    opts
    |> Keyword.fetch!(:send_error)
    |> ResourceContext.invoke([conn, 403, %{"error" => "forbidden_origin"}])
    |> halt()
  end

  @doc false
  @spec apply_post_quantum_signatures_opt(keyword()) :: keyword()
  def apply_post_quantum_signatures_opt(opts) do
    case Keyword.fetch(opts, :post_quantum_signatures) do
      :error ->
        opts

      {:ok, enabled} when is_boolean(enabled) ->
        opts
        |> Keyword.delete(:post_quantum_signatures)
        |> wrap_config_post_quantum!(enabled)

      {:ok, invalid} ->
        raise ArgumentError,
              "AttestoMCP.Plug.Authenticate :post_quantum_signatures must be a boolean; got #{inspect(invalid)}"
    end
  end

  defp wrap_config_post_quantum!(opts, enabled) do
    case Keyword.fetch(opts, :config) do
      {:ok, source} ->
        Keyword.put(opts, :config, wrap_config_source!(source, enabled))

      :error ->
        raise ArgumentError, "AttestoMCP.Plug.Authenticate :post_quantum_signatures requires :config"
    end
  end

  defp wrap_config_source!(%Config{} = config, enabled), do: %{config | post_quantum_signatures: enabled}

  defp wrap_config_source!(source, enabled) when is_function(source, 0),
    do: {__MODULE__, :resolve_post_quantum_config, [source, enabled]}

  defp wrap_config_source!({module, fun} = source, enabled) when is_atom(module) and is_atom(fun),
    do: {__MODULE__, :resolve_post_quantum_config, [source, enabled]}

  defp wrap_config_source!({module, fun, args} = source, enabled)
       when is_atom(module) and is_atom(fun) and is_list(args),
       do: {__MODULE__, :resolve_post_quantum_config, [source, enabled]}

  defp wrap_config_source!(other, _enabled) do
    raise ArgumentError,
          "AttestoMCP.Plug.Authenticate :post_quantum_signatures requires :config to be an %Attesto.Config{}, " <>
            "zero-arity function, or MFA tuple; got #{inspect(other)}"
  end

  @doc false
  @spec resolve_post_quantum_config(term(), boolean()) :: Config.t()
  def resolve_post_quantum_config(source, enabled) when is_boolean(enabled) do
    case ResourceContext.invoke(source, []) do
      %Config{} = config ->
        %{config | post_quantum_signatures: enabled}

      other ->
        raise ArgumentError,
              "AttestoMCP.Plug.Authenticate :post_quantum_signatures requires :config to resolve to an " <>
                "%Attesto.Config{}; got #{inspect(other)}"
    end
  end

  @doc false
  defdelegate host_allowed?(conn, hosts), to: ResourceAuthenticate

  @doc """
  Returns the DPoP target URI (`htu`) a proof must sign for `conn` when the
  plug is configured with `opts` and no `:htu`: the origin resolved by
  `AttestoMCP.Metadata.resolve_origin/2` followed by `conn.request_path`.

  With a pinned `:base_url` or `:origin`, the request's scheme, `Host` header,
  and port do not affect the result. A pinned value carrying a path prefix is
  joined with `conn.request_path`, which matches a proxy that strips that
  prefix before the request reaches the application. Without a pin, the
  resolved origin is the request's own.

      iex> conn = Plug.Test.conn(:post, "http://10.0.0.5:4000/mcp")
      iex> AttestoMCP.Plug.Authenticate.dpop_target_uri(conn, base_url: "https://mcp.example.com")
      "https://mcp.example.com/mcp"
  """
  defdelegate dpop_target_uri(conn, opts), to: ResourceAuthenticate

  @doc false
  defdelegate oauth_error_opts(opts), to: ResourceAuthenticate

  @doc false
  defdelegate oauth_error_metadata_opts(opts), to: ResourceAuthenticate

  @doc false
  defdelegate resolve_resource_metadata_url(conn, callback, fallback), to: ResourceAuthenticate

  @doc false
  defdelegate resolve_resource_metadata_url(conn, callback, fallback, allow_http?), to: ResourceAuthenticate

  @doc false
  defdelegate resolve_validated_resource_metadata_url(conn, resolver, allow_http?), to: ResourceAuthenticate

  @doc false
  @deprecated "Pass :resource_metadata to Attesto.Plug.OAuthError"
  defdelegate metadata_www_authenticate(opts), to: ResourceAuthenticate
end
