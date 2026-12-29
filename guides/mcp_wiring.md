# Wiring an MCP server

This guide wires `attesto_mcp` in front of an existing MCP transport or a
custom server: configure Attesto, publish the discovery metadata, protect the
endpoint, and test the result. For a new Attesto-native server, use
[`attesto_mcp_server`](https://hexdocs.pm/attesto_mcp_server) instead; its
Phoenix installer generates this boundary together with the supervised MCP
server, protocol routes, and starter registrations.

## How the pieces fit

A client reaches a protected MCP endpoint in four steps:

1. It requests the resource URL without a token and receives a 401 whose
   `WWW-Authenticate` challenge carries a `resource_metadata` pointer
   (RFC 9728 §5.1). Many MCP clients also derive the §3.1 path-inserted
   well-known URI from the resource URL directly
   (`https://mcp.example.com/mcp` gives
   `/.well-known/oauth-protected-resource/mcp`), often before the first
   request.
2. It fetches the metadata document, reads `resource` and
   `authorization_servers`, and fetches the authorization server's RFC 8414
   metadata from the issuer.
3. It requests a token, sending the `resource` value as the RFC 8707
   `resource` parameter. The authorization server mints the token's `aud` to
   that value.
4. It calls the MCP endpoint with the token. The plug verifies it and checks
   that `aud` names this resource.

The metadata route and the protection plug each take a resource path and an
origin. Give both the same values and the chain holds for each endpoint:
`metadata.resource == requested resource == token aud == validated audience`.
Both compute the identifier with `AttestoMCP.Metadata.resource_identifier/3`.

## Attesto config

Token, DPoP, and mTLS verification is delegated to Attesto, so the host
supplies an `Attesto.Config`, or a zero-arity function returning one:

```elixir
defmodule MyApp.Attesto do
  def config do
    Attesto.Config.new(
      issuer: "https://auth.example.com",
      audience: "https://mcp.example.com/mcp",
      keystore: MyApp.Attesto.Keystore,
      principal_kinds: MyApp.Attesto.principal_kinds()
    )
  end
end
```

`Attesto.Config` documents each field.

## The installer

In a Phoenix application with Igniter, `mix attesto_mcp.install` writes the
metadata route and the protection pipeline described in the next two
sections:

```bash
mix attesto_mcp.install \
  --config-module MyApp.Attesto \
  --base-url https://mcp.example.com \
  --resource-path /mcp \
  --scopes mcp:tools:call
```

- `--config-module` is required, so the installer cannot generate a pipeline
  that fails every request. `--config-function` names the zero-arity function
  when it is not `config`. The generated code passes the escape-safe
  `{MyApp.Attesto, :config}` tuple to both the plug and the metadata route.
- `--base-url` is required, because a generated audience policy must not
  trust the request `Host`.
- `--resource-path` defaults to `/mcp`, `--scopes` to `mcp:use`, and
  `--router` to the application's discovered router.

The generated protection uses `resource_audience: :resource` with the given
base URL, path, and scopes. The generated metadata declaration uses
`root: false`. Running the installer again for the same resource changes
nothing; running it for another resource adds another path-inserted metadata
document and never a shared root.

## Publish the metadata

`use AttestoMCP.Router` imports `attesto_mcp_protected_resource_metadata/2`,
which serves `/.well-known/oauth-protected-resource/<path>` for a resource.
Declare it at the router root, not inside a path-prefixed scope:

```elixir
defmodule MyAppWeb.Router do
  use Phoenix.Router
  use AttestoMCP.Router

  pipeline :api do
    plug :accepts, ["json"]
  end

  scope "/" do
    pipe_through :api

    attesto_mcp_protected_resource_metadata "/mcp",
      scopes: [AttestoMCP.Scopes.tools_call()],
      config: {MyApp.Attesto, :config},
      base_url: "https://mcp.example.com"
  end
end
```

`:scopes` is served as `scopes_supported`. One of `:config`, `:issuer`, or
`:authorization_servers` is required; the request authority is never
advertised as the authorization server. `:resource_name`,
`:tls_client_certificate_bound_access_tokens`, and the other RFC 9728 members
are accepted. Route options are compiled, so callbacks must be remote
captures or `{Mod, :fun}` tuples.

The served document's `resource` equals the identifier its URI was derived
from, as RFC 9728 §3.3 requires.

These routes publish metadata only. They do not configure token acceptance;
the protection plug does.

### Caching

A document whose `resource` comes from a static `:resource`, `:base_url`, or
`:origin` string is served with `Cache-Control: public, max-age=3600`. A
document built by an origin callback or derived from the request `Host` is
served with `Cache-Control: no-store`, so a shared cache cannot hand one
caller's document to others.

### Several resources and the root document

Declare one call per resource. Each gets its own path-inserted document and
scope list.

The unsuffixed `/.well-known/oauth-protected-resource` document exists for
clients that predate the path-inserted form. A router with a single resource
serves it for that resource by default. A shared root cannot identify several
resources, so once a second resource is declared the root is never assigned
implicitly: if the first declaration relied on the default, adding a second
is a compile-time error until the first sets `:root` explicitly.

Serve no root document:

```elixir
attesto_mcp_protected_resource_metadata "/mcp/foo",
  scopes: ["foo:mcp:tools:call"],
  config: {MyApp.Attesto, :config},
  base_url: "https://mcp.example.com",
  root: false

attesto_mcp_protected_resource_metadata "/mcp/bar",
  scopes: ["bar:mcp:tools:call"],
  config: {MyApp.Attesto, :config},
  base_url: "https://mcp.example.com",
  root: false
```

Or set `root: true` on exactly one declaration for clients that require the
unsuffixed document. A second `root: true` is a compile error.

### Building the document without Phoenix

`AttestoMCP.Metadata.protected_resource/3` builds the same document from a
connection and a resource path, and `protected_resource/1` from explicit
values:

```elixir
metadata =
  AttestoMCP.Metadata.protected_resource(conn, "/mcp",
    authorization_servers: ["https://auth.example.com"],
    base_url: "https://mcp.example.com",
    resource_name: "Example MCP server",
    scopes_supported: AttestoMCP.Scopes.all(),
    tls_client_certificate_bound_access_tokens: true
  )
```

`dpop_signing_alg_values_supported` defaults to every classical DPoP
algorithm Attesto verifies. Pass `:authenticate` with the option list given
to the protection plug and the member follows that mount: it lists the
algorithms the mount accepts, and is left out when the mount does not accept
DPoP. A Bearer-only resource can also pass
`dpop_signing_alg_values_supported: false`.

## Protect the endpoint

`AttestoMCP.Plug.ProtectResource` authenticates the token and then enforces
scopes. Its `:resource_path` is the path mounted for discovery above, so the
`resource_metadata` challenge on a 401 points at that route.

```elixir
pipeline :mcp do
  plug AttestoMCP.Plug.ProtectResource,
    config: &MyApp.Attesto.config/0,
    resource_path: "/mcp",
    base_url: "https://mcp.example.com",
    resource_audience: :resource,
    replay_check: &MyApp.DPoPReplay.check_and_record/2,
    scopes: [AttestoMCP.Scopes.tools_call()],
    principal: &MyApp.Principals.from_token/2
end

scope "/" do
  pipe_through :mcp

  forward "/mcp", MyApp.MCPServerPlug
end
```

This is equivalent to `AttestoMCP.Plug.Authenticate` followed by
`AttestoMCP.Plug.RequireScopes`; use the two separately when other plugs run
between them.

The protection pipeline has no `plug :accepts`. MCP clients open the
server-to-client stream with `GET` and `Accept: text/event-stream`, which
Phoenix maps to no format unless the host registers one with `:mime`, so
`:accepts` would answer that request with 406 before authentication. The MCP
transport negotiates the media type itself.

`:principal` receives the verified claims and the sender context and returns
`{:ok, principal}` or `{:error, reason}`. See `AttestoMCP.Plug.Authenticate`.

### Audience policy

`Authenticate.init/1`, `ProtectResource.init/1`, and
`ProtectResource.prepare/1` raise unless the options include
`:resource_audience` or `:trusted_audiences`. Metadata routes, an origin pin,
and `config.audience` do not select a policy, and `resource_audience: nil` or
`false` does not opt out. The two options are mutually exclusive; configuring
both raises.

`resource_audience: :resource` validates `aud` against the endpoint's
identifier, `:base_url` joined with `:resource_path`, in place of the host's
global `config.audience`:

- A scalar `aud` must equal the identifier.
- Every member of an array-valued `aud` must equal it, so a token cannot add
  a sibling audience and remain valid.
- A pinned `:base_url` or `:origin` is required. Initialization raises when
  the pin is absent or malformed, so the request `Host` and forwarded headers
  cannot select the accepted audience.

`:resource_audience` also accepts a literal identifier, a `(conn -> uri)`
function, or a `{Mod, :fun}` tuple. A callback must return a valid
identifier; `nil` or a malformed result fails authentication and never
disables confinement for that request.

`:trusted_audiences` is the deliberate alternative: a non-empty list of
non-empty identifiers, or a one-arity claims resolver returning one. It is
the complete trusted set and replaces `config.audience`; every member of an
array-valued `aud` must occur in it. To keep the configured identifier, pass
`trusted_audiences: [config.audience]` explicitly. A resolver selects trusted
configuration from verified claims, never derives trust from `aud` itself,
and performs no side effects; `Attesto.Token.verify/3` states the contract.
Malformed static policies raise at initialization and invalid resolver
results fail authentication.

### Reading the verified identity

After authentication, downstream code reads:

- `conn.assigns.attesto_mcp_claims`
- `conn.assigns.attesto_mcp_scopes`
- `conn.assigns.attesto_mcp_sender`
- `conn.assigns.attesto_mcp_principal`, if `:principal` is configured
- `conn.assigns.attesto_context`, a
  `%{subject, client_id, scope, claims, cnf, principal}` map in the shape
  `AttestoPhoenix.Plug.Authenticate` assigns

`:claims_key`, `:scopes_key`, `:sender_key`, `:principal_key`, and
`:context_key` rename them.

### Scopes that depend on the MCP method

When one endpoint serves methods with different scope requirements, use the
boundary in two phases. Authenticate, classify the bounded request envelope,
then authorize before dispatch:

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

`authenticate/2` verifies the token and any sender constraint once and binds
the connection to that prepared boundary. `authorize/3` refuses a connection
authenticated by a different boundary. An empty scope list means
authenticated access, not public access. The host calls `authorize/3` before
dispatch; passing a prepared boundary to the ordinary Plug `call/2` raises
instead of dispatching without authorization.

## DPoP

`:replay_check` enables DPoP (RFC 9449) on a mount. The callback takes the
proof `jti` and a TTL and records it: an ETS store for a single node, a
database-backed store for a cluster.

```elixir
replay_check: &MyApp.DPoPReplay.check_and_record/2
```

Without it, every DPoP request is refused and the mount accepts Bearer and
mTLS-bound tokens only. Attesto core has a lower-level option that
acknowledges running without replay protection; see `Attesto.Plug.Authenticate`.

A mount that accepts DPoP refuses to initialize unless `:base_url`,
`:origin`, `:htu`, or `allow_dynamic_origin: true` with `:allowed_hosts` is
set, because the URI a proof signs must not follow the request `Host`. See
[The DPoP target URI](proxy_origin.md#the-dpop-target-uri).

To require server nonces, pass `:nonce_check` and `:nonce_issue` together. A
nonce failure returns `use_dpop_nonce` with a fresh `DPoP-Nonce` header so
the client can retry.

To make a resource DPoP-only, set `dpop_bound_access_tokens_required: true`.
Bearer presentation is then refused before token verification, and the DPoP
challenge lists the proof algorithms the mount accepts. Publish the same
`dpop_bound_access_tokens_required: true` value and the effective
`dpop_signing_alg_values_supported` list in that endpoint's metadata so
clients select DPoP before obtaining a token. `:dpop_algs` narrows the
accepted and advertised algorithms.

ML-DSA proofs and tokens are a separate opt-in; see
[Post-quantum verification on an MCP resource server](post_quantum.md).

## mTLS-bound tokens

For RFC 8705 certificate-bound tokens, supply certificate context from the
TLS layer. The callback returns the DER-encoded certificate the TLS layer
already authenticated, or `nil` when none was presented:

```elixir
plug AttestoMCP.Plug.ProtectResource,
  config: &MyApp.Attesto.config/0,
  resource_path: "/mcp",
  base_url: "https://mcp.example.com",
  resource_audience: :resource,
  scopes: [AttestoMCP.Scopes.tools_call()],
  cert_der: &MyApp.TLS.client_certificate_der/1
```

## Combined authorization server and multiple MCP resources

One Phoenix host can mount the `attesto_phoenix` authorization-server routes
and one protected-resource metadata declaration per MCP endpoint.
`attesto_routes` also serves a root protected-resource document, so each
metadata route gets exactly one owner:

- With a single resource, `attesto_routes(protected_resource_paths: ["/mcp"])`
  can serve both the root and the path-inserted document in place of this
  package's macro.
- With several resources, or when using this package's macro, pass
  `root: false` to the macro or `protected_resource_root: false` to
  `attesto_routes`.

```elixir
scope "/" do
  attesto_routes(
    prefix: "/mcp",
    pipeline: :oauth_common,
    route_pipelines: [
      interactive: [:oauth_interactive, :oauth_common]
    ],
    registration: true,
    protected_resource_root: false
  )

  attesto_mcp_protected_resource_metadata "/mcp/alpha",
    scopes: ["alpha:tools"],
    config: {MyApp.Attesto, :resource_config},
    base_url: "https://mcp.example.com",
    root: false

  attesto_mcp_protected_resource_metadata "/mcp/beta",
    scopes: ["beta:tools"],
    config: {MyApp.Attesto, :resource_config},
    base_url: "https://mcp.example.com",
    root: false
end
```

Protect the resources with matching paths, origins, and scope lists:

```elixir
pipeline :mcp_alpha do
  plug AttestoMCP.Plug.ProtectResource,
    config: &MyApp.Attesto.resource_config/0,
    resource_path: "/mcp/alpha",
    scopes: ["alpha:tools"],
    base_url: "https://mcp.example.com",
    resource_audience: :resource
end

pipeline :mcp_beta do
  plug AttestoMCP.Plug.ProtectResource,
    config: &MyApp.Attesto.resource_config/0,
    resource_path: "/mcp/beta",
    scopes: ["beta:tools"],
    base_url: "https://mcp.example.com",
    resource_audience: :resource
end
```

The authorization-server configuration allows both exact identifiers, so
clients can send them as RFC 8707 `resource` parameters and receive confined
access-token audiences:

```elixir
resource_indicators: [
  allowed_resources: [
    "https://mcp.example.com/mcp/alpha",
    "https://mcp.example.com/mcp/beta"
  ]
]
```

A token for `/mcp/alpha` is then refused at `/mcp/beta` even if both required
the same scope. The host still owns its session and resource-owner
authentication, CSRF, and content-negotiation policy; externally submitted
OAuth protocol POSTs should not inherit generic browser-only handling.

## Client registration at the authorization server

How a client identifies itself is settled between the client and the
authorization server. The token this package validates is the same either
way, so no `attesto_mcp` wiring changes with the choice. It matters when
choosing what to enable on the authorization server.

The MCP authorization specification (2026-07-28) prefers Client ID Metadata
Documents (CIMD): the client uses an HTTPS URL as its `client_id`, and the
authorization server dereferences that URL to a JSON metadata document. There
is no registration request and no per-client state on the server. Dynamic
client registration (RFC 7591) is deprecated in favour of it.

`attesto_phoenix` implements both. CIMD is off by default and enabled through
its `:client_id_metadata` configuration; the registration endpoint is also
opt-in. A CIMD client is public (`none` with PKCE) or uses `private_key_jwt`,
and never carries a shared secret. Installed applications are supported
through the document's RFC 8252 §7.3 loopback redirect URIs.

Authorization-server metadata is published at the issuer:

```elixir
Attesto.Discovery.metadata(config,
  authorization_endpoint: "https://auth.example.com/oauth/authorize",
  token_endpoint_auth_methods_supported: ["client_secret_basic", "private_key_jwt"],
  registration_endpoint: "https://auth.example.com/oauth/register"
)
```

Advertise registration response fields such as `client_secret_expires_at`,
`registration_access_token`, and `registration_client_uri` only if the
authorization server returns and persists them correctly.

## Test the binding contract

`AttestoMCP.Test.DPoPAssertions` ships ExUnit assertions that drive a wired
pipeline and check DPoP binding: a DPoP-bound token presented as a plain
Bearer token is rejected, and the same token presented with a valid proof is
accepted. `AttestoMCP.Test.Factory` mints the tokens and proofs, and
`AttestoMCP.Test.DPoPReplay` is a node-local replay callback for tests.

`Factory.config/1` writes process-global application configuration and
restores it on exit, so call it from a test module that is not `async: true`.
The factory mints tokens for the audience `Factory.htu/0` returns and signs
proofs for the same URI.

```elixir
defmodule MyAppWeb.MCPAuthTest do
  use ExUnit.Case, async: false
  import AttestoMCP.Test.DPoPAssertions

  alias AttestoMCP.Plug.ProtectResource
  alias AttestoMCP.Test.{DPoPReplay, Factory}

  setup do
    %{config: Factory.config()}
  end

  test "the MCP pipeline enforces DPoP binding", %{config: config} do
    opts =
      ProtectResource.init(
        config: config,
        resource_audience: Factory.htu(),
        htu: &Factory.htu/1,
        replay_check: DPoPReplay.callback(),
        scopes: [AttestoMCP.Scopes.tools_call()]
      )

    plug = fn conn -> ProtectResource.call(conn, opts) end

    assert_dpop_bound_bearer_rejected(plug, config, scopes: [AttestoMCP.Scopes.tools_call()])
    assert_dpop_proof_accepted(plug, config, scopes: [AttestoMCP.Scopes.tools_call()])
  end
end
```

To test the host's own pipeline module instead, pass a function that calls
it, and give `assert_dpop_proof_accepted/3` an `:htu` matching the URI that
pipeline expects. The post-quantum guide has the
[ML-DSA variant](post_quantum.md#testing-your-mcp-pipeline) of this test.
