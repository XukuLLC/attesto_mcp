# AttestoMCP

[![Hex.pm](https://img.shields.io/hexpm/v/attesto_mcp)](https://hex.pm/packages/attesto_mcp)
[![Hexdocs.pm](https://img.shields.io/badge/docs-hexdocs.pm-blue)](https://hexdocs.pm/attesto_mcp)
[![Elixir CI](https://github.com/XukuLLC/attesto_mcp/actions/workflows/elixir.yml/badge.svg)](https://github.com/XukuLLC/attesto_mcp/actions/workflows/elixir.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](https://github.com/XukuLLC/attesto_mcp/blob/main/LICENSE)
[![Elixir](https://img.shields.io/badge/elixir-%E2%89%A5%201.18-purple)](https://elixir-lang.org)

OAuth resource-server plugs for HTTP Model Context Protocol (MCP) servers in
Plug and Phoenix. They protect the MCP endpoint, publish OAuth discovery
metadata, verify Bearer, DPoP, and mTLS access tokens, enforce scopes, and
hand the verified identity to the server implementation.

## What it is and is not

The MCP authorization specification (2026-07-28) treats a protected HTTP MCP
server as an OAuth resource server. An MCP server library supplies tools,
prompts, resources, and transport lifecycle. This package supplies the
resource-server work at the HTTP boundary in front of it:

- Challenge an unauthenticated client with an RFC 9728 `resource_metadata`
  pointer so it can discover where to authorize.
- Serve the RFC 9728 protected-resource metadata document.
- Verify access tokens locally by signature, issuer, audience, expiry, and
  sender constraint (RFC 9449 DPoP, RFC 8705 mTLS).
- Refuse a DPoP-bound token presented as a plain Bearer token, and an
  mTLS-bound token presented without the matching certificate.
- Enforce route-level scopes before the request reaches the MCP server.
- Render 401 and 403 responses through one host-controlled error envelope.
- Assign the verified subject, client, scopes, and claims where downstream
  code reads them.

It does not implement MCP, JSON-RPC, tools, prompts, resources, transports, or
server lifecycle, and it has no dependency on a particular Elixir MCP SDK. It
does not issue tokens or register clients; an authorization server does that.
The host owns application authorization policy such as roles, tenants, and
tool visibility.

Verification is delegated to [`attesto`](https://hex.pm/packages/attesto), the
same engine behind an OpenID Certified authorization server, including the
FAPI 2.0 Security Profile and Message Signing profiles. Certification covers
the OpenID Provider role, not a resource server, but the JWT, JWKS, DPoP,
mTLS, and audience handling at this boundary is the code those suites
exercise.

### Which Attesto package to use

| Package | Role |
| --- | --- |
| [`attesto_mcp_server`](https://hex.pm/packages/attesto_mcp_server) | Complete authenticated MCP server over Streamable HTTP and stdio, built on this package, with a Phoenix installer. Start here for a new server. |
| `attesto_mcp` (this package) | The Plug boundary alone, for an existing MCP transport or a custom server. |
| [`attesto`](https://hex.pm/packages/attesto) | Transport-neutral OAuth, OIDC, FAPI, DPoP, and mTLS engine beneath the others. |
| [`attesto_phoenix`](https://hex.pm/packages/attesto_phoenix) | Phoenix/Ecto authorization server: routes, controllers, client registration, stores. |
| [`attesto_client`](https://hex.pm/packages/attesto_client) | OAuth, OIDC, and FAPI client flows and verification. |

## Installation

```elixir
def deps do
  [
    {:attesto_mcp, "~> 2.17"}
  ]
end
```

`attesto`, `jose`, `plug`, and `telemetry` are required. Phoenix is optional
and needed only by `AttestoMCP.Router` and `AttestoMCP.MetadataController`;
the three plugs work in a Plug-only application. Igniter is optional and
needed only by the installer.

## Quick start

The host supplies an `Attesto.Config` that names the authorization server it
trusts. The examples assume a zero-arity `MyApp.Attesto.config/0` returning
one; see [Attesto config in the wiring guide](guides/mcp_wiring.md#attesto-config).

In a Phoenix application with Igniter, the installer writes the two pieces
below into the router:

```bash
mix attesto_mcp.install \
  --config-module MyApp.Attesto \
  --base-url https://mcp.example.com \
  --resource-path /mcp \
  --scopes mcp:tools:call
```

`--config-module` and `--base-url` are required. `--resource-path` defaults to
`/mcp` and `--scopes` to `mcp:use`. `mix help attesto_mcp.install` lists every
option.

By hand, publish the metadata document and protect the endpoint with the same
path, origin, and scopes:

```elixir
defmodule MyAppWeb.Router do
  use Phoenix.Router
  use AttestoMCP.Router

  pipeline :api do
    plug :accepts, ["json"]
  end

  pipeline :mcp do
    plug AttestoMCP.Plug.ProtectResource,
      config: &MyApp.Attesto.config/0,
      resource_path: "/mcp",
      base_url: "https://mcp.example.com",
      resource_audience: :resource,
      replay_check: &MyApp.DPoPReplay.check_and_record/2,
      scopes: [AttestoMCP.Scopes.tools_call()]
  end

  scope "/" do
    pipe_through :api

    attesto_mcp_protected_resource_metadata "/mcp",
      scopes: [AttestoMCP.Scopes.tools_call()],
      config: {MyApp.Attesto, :config},
      base_url: "https://mcp.example.com"
  end

  scope "/" do
    pipe_through :mcp

    forward "/mcp", MyApp.MCPServerPlug
  end
end
```

With this in place:

- `GET /.well-known/oauth-protected-resource/mcp` serves metadata whose
  `resource` is `https://mcp.example.com/mcp` and whose
  `authorization_servers` is the configured issuer.
- A request to `/mcp` without a valid token gets a 401 whose
  `WWW-Authenticate` challenge points at that document.
- A token is accepted only when its `aud` is `https://mcp.example.com/mcp`
  and it carries `mcp:tools:call`.
- `:replay_check` enables DPoP. Omit it for an endpoint that accepts only
  Bearer and mTLS-bound tokens.

Callbacks in a router pipeline must be remote captures (`&Mod.fun/n`) or
`{Mod, :fun}` tuples, not anonymous functions, because Plug compiles pipeline
options.

After authentication, downstream code reads the identity from `conn.assigns`:

| Assign | Value |
| --- | --- |
| `attesto_mcp_claims` | the verified token claims |
| `attesto_mcp_scopes` | the granted scopes as a list |
| `attesto_mcp_sender` | the sender-constraint context |
| `attesto_mcp_principal` | the result of the `:principal` callback, when one is configured |
| `attesto_context` | a `%{subject, client_id, scope, claims, cnf, principal}` map, the same shape `AttestoPhoenix.Plug.Authenticate` assigns |

[Wiring an MCP server](guides/mcp_wiring.md) walks through each step in full,
including several resources on one host and a combined authorization server
and resource server.

## Capabilities

### Protecting an endpoint

`AttestoMCP.Plug.ProtectResource` runs `AttestoMCP.Plug.Authenticate` and then
`AttestoMCP.Plug.RequireScopes` in order, so a route declares both in one plug
and both refusals render through the same error envelope and challenge. The
two plugs can also be used separately. Options are documented in each module.

### Audience policy

Every authentication boundary takes an explicit audience policy:
`:resource_audience` or `:trusted_audiences`. `Authenticate.init/1`,
`ProtectResource.init/1`, and `ProtectResource.prepare/1` raise without one.
Publishing metadata, pinning an origin, or setting `config.audience` does not
select a policy.

`resource_audience: :resource` validates `aud` against this endpoint's
identifier, the pinned `:base_url` joined with `:resource_path`. The metadata
route advertises the same identifier, so a client that follows RFC 8707
requests a token for it and a token minted for a sibling endpoint is refused.
The `:resource` form requires a pinned `:base_url` or `:origin`.
[Audience policy](guides/mcp_wiring.md#audience-policy) in the wiring guide
covers array-valued `aud`, literal and callback identifiers, and
`:trusted_audiences`.

### Scopes

`AttestoMCP.Scopes` provides conventional scope strings: `mcp:tools:read`,
`mcp:tools:call`, `mcp:resources:read`, and `mcp:prompts:read`, plus a
server-specific prefix:

```elixir
AttestoMCP.Scopes.server("search", :tools_call)
# "search:mcp:tools:call"
```

These are naming helpers, not policy. The authorization server decides what
to issue and each route decides what to require. `offline_access` is refused
as a required or advertised scope.

When one endpoint serves MCP methods with different scope requirements,
`ProtectResource.prepare/1`, `authenticate/2`, and `authorize/3` split the
boundary so the host can classify the request between authentication and
authorization. See
[Scopes that depend on the MCP method](guides/mcp_wiring.md#scopes-that-depend-on-the-mcp-method).

The 401 challenge omits `scope` by default; `:challenge_scopes` adds it. See
[Scopes in the challenge](guides/proxy_origin.md#scopes-in-the-challenge).

### DPoP

Passing `:replay_check` enables DPoP (RFC 9449). The callback records each
proof `jti`: an ETS table for one node, a shared store for a cluster. Without
it, DPoP requests are refused and the endpoint accepts Bearer and mTLS-bound
tokens only.

A mount that accepts DPoP refuses to initialize unless the URI a proof must
sign (`htu`) is fixed by `:base_url`, `:origin`, an explicit `:htu`, or
`allow_dynamic_origin: true` with `:allowed_hosts`. With `:base_url` pinned,
the `htu` is that origin followed by the request path, whatever the request's
scheme, `Host`, or port.

`dpop_bound_access_tokens_required: true` refuses Bearer presentation on the
endpoint. `:nonce_check` with `:nonce_issue` enables server nonces; a nonce
failure returns `use_dpop_nonce` with a fresh `DPoP-Nonce` header.

Details: [DPoP](guides/mcp_wiring.md#dpop) in the wiring guide and
[The DPoP target URI](guides/proxy_origin.md#the-dpop-target-uri).

### mTLS-bound tokens

For RFC 8705 certificate-bound tokens, pass `:cert_der`, a callback returning
the DER-encoded client certificate the TLS layer authenticated, or `nil`. See
[mTLS-bound tokens](guides/mcp_wiring.md#mtls-bound-tokens).

### Origin pinning and browser origins

`:base_url` (or `:origin`) is the external origin clients use for the
resource. It fixes the advertised `resource`, the challenge URL, the
`:resource` audience, and the DPoP `htu`, so a proxy-rewritten or spoofed
`Host` cannot change them. The plugs also validate the request `Origin` header
before authentication, as MCP Streamable HTTP requires; `:allowed_origins`
adds browser origins other than the resource's own.
[Pinning the origin behind a reverse proxy](guides/proxy_origin.md) covers
both.

### Metadata

`AttestoMCP.Router` mounts RFC 9728 metadata routes. For Plug-only hosts,
`AttestoMCP.Metadata.protected_resource/3` builds the document:

```elixir
AttestoMCP.Metadata.protected_resource(conn, "/mcp",
  authorization_servers: ["https://auth.example.com"],
  base_url: "https://mcp.example.com",
  resource_name: "Example MCP server",
  scopes_supported: [AttestoMCP.Scopes.tools_call()]
)
```

The authorization server always comes from `:config`, `:issuer`, or
`:authorization_servers`, never from the request. See
[Publish the metadata](guides/mcp_wiring.md#publish-the-metadata) for
several resources, the unsuffixed root document, and caching.

Authorization-server metadata (RFC 8414) belongs at the issuer and is built by
`Attesto.Discovery.metadata/2` or served by `attesto_phoenix`.

### Principal, step-up, and error rendering

- `:principal` maps verified claims and sender context to a host principal.
  A rejection answers 401; `{:error, {:temporarily_unavailable, reason}}`
  answers 503.
- `:step_up` on `ProtectResource` adds an RFC 9470 requirement
  (`acr_values`, `max_age`) to a route.
- `:send_error`, `:www_authenticate`, and `:no_store` let the host render
  every refusal in its own envelope.

`AttestoMCP.Plug.Authenticate` and `AttestoMCP.Plug.ProtectResource` document
these options.

### Post-quantum signatures

RFC 9964 ML-DSA access tokens and DPoP proofs are refused by default.
`post_quantum_signatures: true` on the `Attesto.Config`, or on one plug mount,
enables both. See
[Post-quantum verification on an MCP resource server](guides/post_quantum.md)
for the runtime baseline and rollover order.

### Testing a host pipeline

`AttestoMCP.Test.Factory`, `AttestoMCP.Test.DPoPAssertions`, and
`AttestoMCP.Test.DPoPReplay` mint tokens and proofs and assert that a wired
pipeline enforces DPoP binding. See
[Test the binding contract](guides/mcp_wiring.md#test-the-binding-contract).

### Bridge for an existing `anubis_mcp` server

A host that already runs its MCP transport on the `anubis_mcp` library can
keep it. The compile-guarded `AttestoMCP.Anubis` module projects the verified
identity into that library's frame, and two optional adapters provide
Postgres session persistence and a Horde session registry. The bridge cannot
protect transport operations that run before host callbacks; a host that
requires complete session isolation uses `attesto_mcp_server`. See
[the bridge guide](guides/transport_bridge.md).

## Client registration

How a client obtains a token is settled between the client and the
authorization server. This package validates the token that arrives, and its
wiring is the same for every registration method. The MCP authorization
specification (2026-07-28) prefers Client ID Metadata Documents over RFC 7591
dynamic registration; `attesto_phoenix` implements both. See
[Client registration](guides/mcp_wiring.md#client-registration-at-the-authorization-server).

## Operations

### Telemetry

Every authentication runs inside the `[:attesto_mcp, :authenticate]` span and
every scope decision inside `[:attesto_mcp, :require_scopes]`. The `:stop`
event carries one `:outcome` atom from a bounded set (for example
`:missing_credentials`, `:token_expired`, `:invalid_audience`,
`:sender_constraint_mismatch`, `:dpop_replay`, `:forbidden_origin`,
`:insufficient_scope`, or `:verifier_unavailable`), the refusal's HTTP
`:status`, and, for an authenticated request, its `:binding`. Tokens, claims, principals, scopes, and
error descriptions never enter the metadata.

```elixir
:telemetry.attach(
  "mcp-auth-outcomes",
  [:attesto_mcp, :authenticate, :stop],
  fn _event, %{duration: duration}, %{outcome: outcome}, _config ->
    MyApp.Metrics.observe(:mcp_authentication, duration, outcome: outcome)
  end,
  nil
)
```

`AttestoMCP.Telemetry` lists every event and outcome;
`AttestoMCP.Telemetry.outcome/1` reads the recorded outcome off a connection.

### Error log messages

AttestoMCP makes one `Logger.error` call, with a fixed message and no
metadata of its own:

- `MCP session persistence failed`

It comes from `AttestoMCP.Anubis.SessionStore.Ecto`.

## Security notes

- Deploy AttestoMCP 2.17.1 with Attesto **2.41.0** or later in the 2.x line.
  That floor enforces strict parsing of verified scope claims and rejects
  malformed Bearer and DPoP header credentials at the MCP boundary.
- Use HTTPS for HTTP MCP servers.
- Validate the token audience for the exact MCP endpoint. When one host
  serves more than one resource, use `resource_audience: :resource` with a
  pinned `:base_url` on each.
- Do not accept access tokens in the URI query string.
- The plugs default to `bearer_methods: [:header]`. Enable
  `bearer_methods: [:header, :body]` only if the metadata also advertises body
  credentials and the logging, retry, and replay risks are acceptable.
- Do not pass inbound MCP access tokens through to unrelated upstream
  services.
- Keep access tokens short-lived and scoped to the smallest MCP capability
  that satisfies the request.
- Prefer DPoP or mTLS sender-constrained tokens for MCP servers exposed beyond
  a trusted local environment.

[SECURITY.md](SECURITY.md) has the reporting process and runtime patch floors.

## Versioning and upgrades

This is a stable 2.x release. Public functions remain compatible within 2.x
where security permits. Security and correctness fixes may tighten validation
or derived defaults in a minor release; the [CHANGELOG](CHANGELOG.md)
identifies required migrations and behavior changes. Pin an exact minor when
unchanged behavior is required.

A host that used the Ecto session store before 2.0.0 renames its session
table when upgrading; follow
[Upgrading the Anubis Ecto session table](guides/transport_bridge.md#upgrading-the-anubis-ecto-session-table).

## Development

```bash
mix deps.get
mix format --check-formatted
mix credo --strict
mix test
mix docs
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).
