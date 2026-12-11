# AttestoMCP

[![Hex.pm](https://img.shields.io/hexpm/v/attesto_mcp)](https://hex.pm/packages/attesto_mcp)
[![Hexdocs.pm](https://img.shields.io/badge/docs-hexdocs.pm-blue)](https://hexdocs.pm/attesto_mcp)
[![Elixir CI](https://github.com/XukuLLC/attesto_mcp/actions/workflows/elixir.yml/badge.svg)](https://github.com/XukuLLC/attesto_mcp/actions/workflows/elixir.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](https://github.com/XukuLLC/attesto_mcp/blob/main/LICENSE)
[![Elixir](https://img.shields.io/badge/elixir-%E2%89%A5%201.18-purple)](https://elixir-lang.org)

OAuth resource-server helpers for HTTP MCP servers in Plug/Phoenix: protect the
MCP endpoint, publish OAuth discovery metadata, verify Bearer/DPoP/mTLS access
tokens, enforce scopes, and hand the verified identity to the server
implementation.

The Attesto family also includes:

- [`attesto`](https://hex.pm/packages/attesto) — the transport-neutral OAuth,
  OIDC, FAPI, DPoP, and mTLS engine beneath this package.
- [`attesto_phoenix`](https://hex.pm/packages/attesto_phoenix) — the
  batteries-included Phoenix/Ecto authorization server built on `attesto`.
- [`attesto_client`](https://hex.pm/packages/attesto_client) — OAuth, OIDC,
  and FAPI client flows and verification.
- [`attesto_mcp_server`](https://hex.pm/packages/attesto_mcp_server) — the
  batteries-included authenticated Model Context Protocol server.

For a new Attesto-native MCP server, start with
[`attesto_mcp_server`](https://hex.pm/packages/attesto_mcp_server). It is the
complete Apache-2.0 server built on this package, with MCP 2026-07-28 plus
2025-11-25/2025-06-18 compatibility over Streamable HTTP and stdio, an
opinionated Attesto authorization boundary, and an Igniter installer for
Phoenix hosts.

## Post-quantum deployment

MCP does not add a separate cryptosystem here. Run the host on patched OTP 28.5
or later linked to OpenSSL 3.5 or later, prefer RFC 10024 hybrid TLS, and use
the registered signing algorithms and explicit policy supplied by `attesto`.
RFC 9964 ML-DSA is opt-in and does not extend the FAPI 2.0 allowlist. See the
core [post-quantum deployment guide](https://github.com/XukuLLC/attesto/blob/main/guides/post_quantum.md)
for the runtime audit and rollover plan.

For an RFC 9964 resource-server lane, set `post_quantum_signatures: true` on
the `Attesto.Config` supplied to `AttestoMCP.Plug.ProtectResource` or pass
`post_quantum_signatures: true` directly on the plug for a per-mount opt-in.
The same explicit switch covers ML-DSA access tokens and ML-DSA DPoP proofs;
the default remains classical. Enable verification on every resource before the
authorization server changes its primary signer. See
[the post-quantum guide](guides/post_quantum.md) for rollover, metadata, and
testing examples.

## Why use this

An MCP server library gives you tools, prompts, resources, and transport
lifecycle. OAuth still leaves several resource-server chores at the HTTP
boundary:

- Challenge unauthenticated clients with an RFC 9728 `resource_metadata` pointer
  so ChatGPT, Claude, and other MCP clients can discover how to authorize.
- Verify access tokens locally by signature, issuer, audience, expiry, and
  sender constraint.
- Reject DPoP-bound tokens presented as plain Bearer tokens, and reject
  mTLS-bound tokens without matching certificate context.
- Enforce route-level MCP scopes before the request reaches your tools.
- Render OAuth-compatible 401/403 errors through the same host-controlled
  response envelope.
- Put verified subject, client, scopes, and raw claims where downstream MCP code
  can read them.

`attesto_mcp` packages that glue as Plug modules. Most applications should use
them through `attesto_mcp_server`. Use this package directly when adapting an
existing MCP transport or building a deliberately custom server boundary. The
host still owns application authorization policy in either case.

Verification delegates to [`attesto`](https://hex.pm/packages/attesto), the
same engine behind an OpenID
Certified authorization server, including its certified FAPI 2.0 Security
Profile and Message Signing profiles. Certification covers the OpenID Provider
role rather than a resource server, but the JWT, JWKS, DPoP, mTLS, and audience
handling used at this boundary is the same engine exercised by those suites.

## MCP authorization and metadata

The MCP authorization spec (2026-07-28) treats a protected HTTP MCP server as an OAuth
resource server. Clients discover authorization information through OAuth
Protected Resource Metadata (RFC 9728), then use Authorization Server Metadata
(RFC 8414) for issuer endpoints.

This package provides builders for:

- `/.well-known/oauth-protected-resource` metadata.
- `authorization_servers` handoff to one or more issuers.
- `issuer`, `jwks_uri`, `authorization_endpoint`, and `token_endpoint` metadata
  via Attesto's authorization-server metadata builder.
- Resource identifier handling through the explicit `:resource` value you pass.

It intentionally avoids a hard dependency on a specific Elixir MCP SDK. The
recommended `attesto_mcp_server` consumes the public boundary directly; the
core remains a normal Plug boundary for custom and existing integrations.

### How clients identify themselves

None of this is the resource server's concern — how a client obtains a token is
settled between it and the authorization server, and `attesto_mcp` only
validates what arrives. It matters when choosing what to enable on the
authorization server, so it is worth stating which way the spec has moved.

The MCP authorization spec (2026-07-28) now prefers **Client ID Metadata Documents** (CIMD):
the client uses an HTTPS URL as its `client_id`, and the authorization server
dereferences that URL to a JSON metadata document. There is no registration
request and no per-client state on the server. Dynamic client registration (RFC
7591) is deprecated in favour of it.

`attesto_phoenix` implements both. CIMD is off by default and enabled through
its `:client_id_metadata` configuration; the registration endpoint is likewise
opt-in. A CIMD client is always public (`none` + PKCE) or `private_key_jwt` — it
can never carry a shared secret — and installed applications are supported
through the document's own RFC 8252 §7.3 loopback redirect URIs.

The token this server validates is the same either way, so no `attesto_mcp`
wiring changes with that choice.

### Per-resource audience confinement (RFC 8707 + RFC 9728)

A protected resource advertises its own identifier as the RFC 9728 metadata
`resource`; a spec-correct client echoes that identifier back as the RFC 8707
`resource` parameter at the token endpoint, and the authorization server mints
the token's `aud` to it (see `attesto`/`attesto_phoenix`). The resource server's
job is the last link: validate that the presented token's `aud` is *this*
resource, so a token minted for a sibling endpoint cannot be replayed here.

`ProtectResource` / `Plug.Authenticate` enforce that with `resource_audience`:

**Breaking:** `Authenticate.init/1`, `ProtectResource.init/1`, and
`ProtectResource.prepare/1` now require an explicit audience policy. Publishing
metadata, pinning an origin, or setting `config.audience` alone is insufficient.
Use the resource-bound recipe below (RFC 8707 §2; RFC 9728 §7.4):

```elixir
plug AttestoMCP.Plug.ProtectResource,
  config: &MyApp.Attesto.config/0,
  resource_path: "/mcp",
  base_url: "https://mcp.example.com",   # pin the origin behind a proxy
  resource_audience: :resource,          # validate aud == this resource's identifier
  scopes: [AttestoMCP.Scopes.tools_call()]
```

`resource_audience: :resource` validates the token's `aud` against this
endpoint's identifier (`base_url` + `resource_path`) instead of the host's
global `config.audience`. A scalar audience must equal that identifier; for an
array-valued `aud`, every member must equal it, so a token cannot add a sibling
audience and remain valid. That identifier is computed by the same
`AttestoMCP.Metadata.resource_identifier/3` that produces the advertised
metadata `resource`, so the chain — `metadata.resource` == requested `resource`
== minted `aud` == validated `aud` — holds by construction. You can also pass a
literal string or a `(conn -> uri)` / `{m, f}` callback.

Audience callbacks must return a valid identifier. A `nil` or malformed result
fails authentication; it never disables route confinement for that request.

`resource_audience` and Attesto core's `trusted_audiences` option are mutually
exclusive. Choose the route-derived convenience option or supply the complete
core policy directly; configuring both raises during plug initialization so
neither policy can silently replace the other.

For a deliberate alternative, pass `trusted_audiences: ["your-resource-id"]`
or a one-arity claims resolver returning a non-empty list of non-empty
identifiers. This is the complete trusted set; it replaces `config.audience`.
Every member of an array-valued `aud` must occur in that set. If retaining the
configured identifier is intentional, pass `trusted_audiences: [config.audience]`
explicitly at initialization. A resolver must select trusted configuration,
never derive trust from `aud` itself, and must not perform side effects; see
`Attesto.Token.verify/3`. Malformed static policies raise at initialization;
invalid resolver results fail authentication. `resource_audience: nil` or
`false` does not opt out: an explicit `trusted_audiences` policy is still required.

`resource_audience: :resource` requires a pinned `:base_url` or `:origin`.
Initialization raises when the pin is absent or malformed, so the request
`Host` and forwarded headers can never select the accepted token audience.

## What this package is not

`attesto_mcp` does not implement MCP, JSON-RPC, tools, prompts, resources,
transports, or server lifecycle. It wraps the HTTP endpoint your MCP server
implementation exposes and connects that endpoint to Attesto's OAuth/OIDC token
verification, DPoP proof verification, mTLS certificate binding, scope algebra,
and metadata builders.

`attesto` is the protocol engine: JWT access tokens, DPoP, mTLS, PKCE, JWKS,
discovery, and scopes. `attesto_mcp` reuses those checks and adds the MCP-facing
Plug boundary consumed by `attesto_mcp_server` and custom integrations.

`attesto_phoenix` is the Phoenix/Ecto authorization-server layer: routes,
controllers, client registration and CIMD, stores, and Phoenix-friendly
configuration. MCP servers that need clients to identify themselves without
prior registration should expose CIMD — or, for the deprecated path, RFC 7591
registration — through the authorization server layer rather than duplicate
either here.

## Installation

```elixir
def deps do
  [
    {:attesto_mcp, "~> 2.14"}
  ]
end
```

For Phoenix apps, the optional Igniter installer can scaffold the protected
resource metadata route and protecting pipeline:

```bash
mix attesto_mcp.install \
  --config-module MyApp.Attesto \
  --base-url https://mcp.example.com \
  --resource-path /mcp \
  --scopes mcp:tools:call
```

The installer emits the public
`attesto_mcp_protected_resource_metadata/2` macro with `root: false` and
generates protection with the same path/scopes plus
`resource_audience: :resource`, the canonical `base_url`, and the escape-safe
`config: {MyApp.Attesto, :config}` callback on both protection and metadata.
`--base-url` is required because a generated audience policy must never trust
the request `Host`. Use `--config-function` when the zero-arity function has
another name. Re-running the same resource is a no-op;
installing another resource adds another path-inserted metadata document but
never an ambiguous shared root. If a legacy client needs the unsuffixed root,
change exactly one declaration to `root: true` explicitly.

For a fuller Phoenix wiring example, see [the MCP wiring guide](guides/mcp_wiring.md).

## Minimal Plug/Phoenix usage

Protect the mounted MCP endpoint before forwarding to whichever MCP server plug
you use:

```elixir
pipeline :mcp_auth do
  plug AttestoMCP.Plug.Authenticate,
    config: &MyApp.Attesto.config/0,
    base_url: "https://mcp.example.com",
    replay_check: &MyApp.DPoPReplay.check_and_record/2,
    resource_path: "/mcp",
    resource_audience: :resource,
    principal: fn claims, sender ->
      MyApp.Principals.from_token(claims, sender)
    end

  plug AttestoMCP.Plug.RequireScopes,
    scopes: [AttestoMCP.Scopes.tools_call()]
end

scope "/" do
  pipe_through [:mcp_auth]
  forward "/mcp", MyApp.MCPServerPlug
end
```

`AttestoMCP.Plug.ProtectResource` composes the two plugs above —
authenticate, then require scopes — into one correctly-ordered, halt-respecting
plug, so a route declares both in a single line and both render through the same
error envelope and `resource_metadata` challenge:

```elixir
plug AttestoMCP.Plug.ProtectResource,
  config: &MyApp.Attesto.config/0,
  replay_check: &MyApp.DPoPReplay.check_and_record/2,
  resource_path: "/mcp",
  base_url: "https://mcp.example.com",
  resource_audience: :resource,
  scopes: [AttestoMCP.Scopes.tools_call()]
```

For an endpoint that must never accept Bearer presentation, add
`dpop_bound_access_tokens_required: true`. The boundary then requires a
DPoP-bound token and proof on every request and returns a DPoP challenge listing
the proof algorithms accepted by the endpoint's effective classical or
post-quantum policy. Configure a shared `replay_check`; this policy does not
weaken the existing replay-store requirement.

When one MCP endpoint serves methods with different scope requirements, use
the same boundary in two explicit phases. Authenticate before inspecting the
bounded request envelope, derive the required scopes from the classified MCP
method, then authorize before dispatch:

```elixir
protection =
  AttestoMCP.Plug.ProtectResource.prepare(
    config: &MyApp.Attesto.config/0,
    replay_check: &MyApp.DPoPReplay.check_and_record/2,
    resource_path: "/mcp",
    base_url: "https://mcp.example.com",
    resource_audience: :resource
  )

conn = AttestoMCP.Plug.ProtectResource.authenticate(conn, protection)

if conn.halted do
  conn
else
  scopes = MyApp.MCPScopes.for_method(classify_bounded_method(conn))
  conn = AttestoMCP.Plug.ProtectResource.authorize(conn, protection, scopes)
  if conn.halted, do: conn, else: MyApp.MCPServerPlug.call(conn, [])
end
```

This verifies the token and any sender constraint once. `authorize/3` uses the
verified Attesto assigns and an empty scope list means authenticated access,
not public access. Calling a prepared boundary through the ordinary Plug
`call/2` entry point raises instead of dispatching without authorization.

After authentication, downstream code can read:

- `conn.assigns.attesto_mcp_claims`
- `conn.assigns.attesto_mcp_scopes`
- `conn.assigns.attesto_mcp_sender`
- `conn.assigns.attesto_mcp_principal`, if `:principal` is configured
- `conn.assigns.attesto_context` - a neutral `%{subject, client_id, scope,
  claims, cnf, principal}` map, the same protocol context
  `AttestoPhoenix.Plug.Authenticate` assigns

For mTLS-bound access tokens, supply certificate context from your TLS layer:

```elixir
plug AttestoMCP.Plug.Authenticate,
  config: &MyApp.Attesto.config/0,
  resource_path: "/mcp",
  base_url: "https://mcp.example.com",
  resource_audience: :resource,
  cert_der: fn conn ->
    MyApp.TLS.client_certificate_der(conn)
  end
```

The callback must return the DER-encoded certificate that the TLS layer already
authenticated, or `nil` when no certificate was presented.

## Metadata

The installer mounts the standard metadata routes for a resource path. When
building metadata directly, serve protected-resource metadata from the
well-known location derived from your MCP resource identifier:

```elixir
metadata =
  AttestoMCP.Metadata.protected_resource(conn, "/mcp",
    authorization_servers: ["https://auth.example.com"],
    resource_name: "Example MCP server",
    scopes_supported: AttestoMCP.Scopes.all(),
    tls_client_certificate_bound_access_tokens: true
  )
```

Router-mounted metadata requires `:config`, `:issuer`, or an explicit
`:authorization_servers` list; the request authority is never advertised as the
authorization server. With a pinned `:base_url`/`:origin` (or an explicit
`:resource`) the response carries `Cache-Control: public, max-age=3600`.
Without one, `resource` is built from the request `Host` and the response
carries `Cache-Control: no-store`, so a shared cache cannot hand one caller's
document to others.

Authorization-server metadata belongs at the issuer:

```elixir
Attesto.Discovery.metadata(config,
  authorization_endpoint: "https://auth.example.com/oauth/authorize",
  token_endpoint_auth_methods_supported: ["client_secret_basic", "private_key_jwt"],
  registration_endpoint: "https://auth.example.com/oauth/register"
)
```

How discovery actually happens: a client hits the resource URL, gets a 401
whose `WWW-Authenticate` challenge carries a `resource_metadata` pointer
(RFC 9728 §5.1) — and modern MCP clients also (often first) derive the §3.1
**path-inserted** well-known URI from the resource URL itself
(`https://host.example/mcp` → `/.well-known/oauth-protected-resource/mcp`).
The path-inserted form must serve a document whose `resource` member equals the
identifier the URI was derived from (§3.3). A single-resource router can also
mount the unsuffixed compatibility document; a multi-resource router must
either omit it or assign it explicitly, never by declaration order. For a
combined AS+RS app that already mounts `attesto_phoenix`'s
`attesto_routes` (which serves the root document), give each PRM route exactly
one owner: single-resource hosts can use
`attesto_routes(protected_resource_paths: ["/mcp"])` instead of this macro,
and hosts using this macro alongside `attesto_routes` should pass `root:
false` here or `protected_resource_root: false` there.

For the complete combined-host pattern—one authorization-server route set,
class-specific OAuth pipelines, two MCP metadata declarations, matching
audience-confined protection, and both RFC 8707 allowed resource identifiers—
see [the MCP wiring guide](guides/mcp_wiring.md#combined-authorization-server-and-multiple-mcp-resources).

Client onboarding belongs to the authorization server, not here. With
`attesto_phoenix` that means enabling CIMD (`:client_id_metadata`) for the
preferred path, and its registration route and callbacks if you still need RFC
7591 — see [How clients identify themselves](#how-clients-identify-themselves).
Only advertise registration response fields such as `client_secret_expires_at`,
`registration_access_token`, and `registration_client_uri` if the authorization
server implementation returns and persists them correctly.

## Scope conventions

The package ships common MCP-style scope strings as conventions:

- `mcp:tools:read`
- `mcp:tools:call`
- `mcp:resources:read`
- `mcp:prompts:read`

Server-specific prefixes are available:

```elixir
AttestoMCP.Scopes.server("search", :tools_call)
# "search:mcp:tools:call"
```

These helpers are not policy. The authorization server decides what to issue and
each MCP route decides what to require.

## DPoP nonce and replay

DPoP proof replay protection is required for protected-resource requests. Pass a
shared `:replay_check` callback, such as an ETS store for a single node or a
database-backed store for clustered deployments. Without that callback, DPoP
requests fail closed through Attesto unless you explicitly acknowledge the risk
with Attesto's lower-level option.

If the server requires DPoP nonces, also pass `:nonce_check` and `:nonce_issue`.
Nonce failures produce `use_dpop_nonce` with a fresh `DPoP-Nonce` header so the
client can retry.

A DPoP proof signs the URI of the request it was made for (`htu`, RFC 9449
§4.3). With `:base_url` or `:origin` pinned, that URI is the pinned origin
followed by the request path, whatever the request's scheme, `Host` header, or
port. Without a pin and without an explicit `:htu`, Attesto builds it from the
request, so a server that answers more than one `Host` accepts a proof made for
another server. Pin `:base_url` on every endpoint that accepts DPoP-bound
tokens, or pass `:htu` when one endpoint answers on several origins. See "DPoP
target URI" in `AttestoMCP.Plug.Authenticate`.

## Telemetry

Every `AttestoMCP.Plug.Authenticate` call (and so every
`AttestoMCP.Plug.ProtectResource` authentication) runs inside the
`[:attesto_mcp, :authenticate]` telemetry span, and every
`AttestoMCP.Plug.RequireScopes` decision inside `[:attesto_mcp, :require_scopes]`.
The `:stop` event's `:outcome` is one atom from a bounded set, such as
`:missing_credentials`, `:token_expired`, `:invalid_audience`,
`:sender_constraint_mismatch`, `:dpop_replay`, `:forbidden_origin`, `:insufficient_scope`, or
`:verifier_unavailable`, with the refusal's HTTP `:status` and, for an
authenticated request, its `:binding`. Tokens, claims, principals, scopes, and
error descriptions never enter the metadata. `AttestoMCP.Telemetry` lists the
events and outcomes; `AttestoMCP.Telemetry.outcome/1` reads the recorded
outcome off a connection.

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

## Optional Anubis compatibility

New Attesto-native servers should use
[`attesto_mcp_server`](https://hex.pm/packages/attesto_mcp_server). Existing
Anubis applications can instead retain their transport and use the optional
`AttestoMCP.Anubis` bridge. The dependency and bridge are compile-guarded, so
other consumers do not pull Anubis into their runtime closure.

Protect the HTTP endpoint with `AttestoMCP.Plug.ProtectResource`, leave the
transport's separate authorization validator disabled, and project the already
verified context into its frame:

```elixir
pipeline :mcp_auth do
  plug AttestoMCP.Plug.ProtectResource,
    config: &MyApp.Attesto.config/0,
    replay_check: &MyApp.DPoPReplay.check_and_record/2,
    resource_path: "/mcp",
    base_url: "https://mcp.example.com",
    resource_audience: :resource,
    scopes: [AttestoMCP.Scopes.tools_call()]
end

# This is Anubis's first host callback for a new live frame; it is not the
# transport-level protocol initializer.
def init(_client_info, frame) do
  {:ok, AttestoMCP.Anubis.put_auth(frame)}
end

def handle_request(request, frame) do
  frame = AttestoMCP.Anubis.put_auth(frame)
  # The frame now carries the verified subject, scopes, claims, and a
  # callback-level session-owner marker.
end
```

Call `put_auth/1` from `init/2` and every later host callback that uses the
authenticated frame. Here, `init/2` is merely the first host callback Anubis
exposes for a new live frame; it is not the transport-level protocol
initializer. The owner marker therefore binds the first identity visible to
that callback to the live frame and rejects a different issuer, subject, or
OAuth client before a later callback uses it. A mismatch raises
`AttestoMCP.Anubis.SessionOwnerMismatchError`; Anubis reports that callback
failure as a failed request or session rather than an OAuth 401/403. Anubis 2.0
handles initialization, GET/SSE, DELETE, and persisted-session recovery before
server callbacks; its normal HTTP recovery path also does not restore saved
frame assigns. This compatibility bridge therefore cannot bind the original
initializer or protect those transport and recovery operations. Applications
requiring complete session isolation should use `attesto_mcp_server`.

The package also retains two optional infrastructure adapters for established
Anubis deployments:

- `AttestoMCP.Anubis.SessionStore.Ecto` provides PostgreSQL-backed session
  persistence and can be wired with `mix attesto_mcp.install.sessions`.
- `AttestoMCP.Anubis.Registry.Horde` provides cluster-wide unique session-name
  ownership through Horde.

See those modules for their complete operational contracts. They are
compatibility integrations, not prerequisites for `attesto_mcp` or
`attesto_mcp_server`.

### Upgrading the Anubis Ecto session table

The Anubis compatibility store uses `attesto_mcp_anubis_sessions`. Releases
before this change used `attesto_mcp_sessions`, which conflicts with the
different session schema generated by `attesto_mcp_server`.

For a fresh installation, run `mix attesto_mcp.gen.session_migration` and use
the generated migration. For an existing Anubis store, first confirm that the
old table has the Anubis columns `session_id`, `state`, and `expires_at` and
does not have the native server columns `namespace` and `record`. Stop every
old application node that can write Anubis sessions before running the rename,
then start only upgraded nodes after the migration completes. The old and new
library versions cannot write concurrently because each addresses a different
table name. Preserve active sessions with a reversible migration like this:

```elixir
def up do
  rename table(:attesto_mcp_sessions), to: table(:attesto_mcp_anubis_sessions)

  execute "ALTER TABLE attesto_mcp_anubis_sessions " <>
            "RENAME CONSTRAINT attesto_mcp_sessions_pkey " <>
            "TO attesto_mcp_anubis_sessions_pkey"

  execute "ALTER INDEX attesto_mcp_sessions_expires_at_index " <>
            "RENAME TO attesto_mcp_anubis_sessions_expires_at_index"
end

def down do
  execute "ALTER INDEX attesto_mcp_anubis_sessions_expires_at_index " <>
            "RENAME TO attesto_mcp_sessions_expires_at_index"

  execute "ALTER TABLE attesto_mcp_anubis_sessions " <>
            "RENAME CONSTRAINT attesto_mcp_anubis_sessions_pkey " <>
            "TO attesto_mcp_sessions_pkey"

  rename table(:attesto_mcp_anubis_sessions), to: table(:attesto_mcp_sessions)
end
```

If `attesto_mcp_sessions` has `namespace` and `record`, it belongs to
`attesto_mcp_server`; leave it in place and generate the new Anubis table.
Adapt the SQL identifiers if an older host migration assigned custom names.

For persisted sessions, implement Anubis `serialize_assigns/1` to limit what is
written even though Anubis 2.0's normal recovery path does not restore those
frame assigns. Retain only non-sensitive application values needed by another
supported or custom path. Remove raw token claims, tokens, principals,
callback-only owner markers, and request-only assigns. Do not share one Ecto
session table across independently trusted Anubis servers; the current store
callbacks do not provide a server namespace.

## Status

A stable `2.x` release. Public functions remain compatible within 2.x where
security permits. Security and correctness fixes may tighten validation or
derived defaults in a minor release; the CHANGELOG identifies required
migrations and behavior changes. Pin an exact minor when unchanged behavior is
required. Pin to `~> 2.15` for the current security boundary.

## Security notes

- Deploy AttestoMCP 2.15.0 with Attesto 2.39.0 or later in the 2.x line. This
  floor supplies the shared protected-resource metadata, strict URI policy, and
  null-aware confirmation checks used directly by the MCP boundary.
- Use HTTPS for HTTP MCP servers.
- Validate token audience/resource identifiers for the exact MCP endpoint. When
  one server fronts more than one resource, enable `resource_audience: :resource`
  with a pinned `:base_url` so a token minted for a sibling resource is rejected
  (see "Per-resource audience confinement" above).
- Do not accept access tokens in the URI query string.
- MCP auth defaults to `bearer_methods: [:header]`. Enable
  `bearer_methods: [:header, :body]` only if your metadata also advertises body
  credentials and you accept the logging, retry, and replay risks.
- Do not pass inbound MCP access tokens through to unrelated upstream services.
- Keep access tokens short-lived and scoped to the smallest MCP capability that
  can satisfy the request.
- Prefer DPoP or mTLS sender-constrained tokens for MCP servers exposed beyond a
  trusted local environment.

## Development

```bash
mix deps.get
mix format --check-formatted
mix credo --strict
mix test
mix docs
```

## Error log messages

AttestoMCP makes one `Logger.error` call, with a fixed message and no
metadata of its own:

- `MCP session persistence failed`

## License

MIT. See [LICENSE](LICENSE).
