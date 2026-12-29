# Pinning the origin behind a reverse proxy

A protected MCP server publishes two values a client trusts:

- the RFC 9728 `resource` identifier, the server's own canonical URL, served
  by the metadata endpoint and echoed in the `WWW-Authenticate`
  `resource_metadata` challenge URL;
- `authorization_servers`, where the client goes to get a token.

`attesto_mcp` never derives `authorization_servers` from the request. A
metadata route supplies `:config`, `:issuer`, or `:authorization_servers`. It
can derive the resource origin from the request, but only for discovery, and
that derivation is wrong behind a proxy. This guide shows how to pin the
origin and what the pin controls.

## Why deriving from the request is wrong behind a proxy

When TLS is terminated upstream and the application sees proxied requests:

- `conn.scheme` is usually `http` and `conn.host` is whatever `X-Forwarded-*`
  rewriting produced, so the advertised `resource` can come out as `http://…`
  or an internal hostname unless every connection is rewritten correctly.
- The request `Host`, or a proxy-rewritten `X-Forwarded-Host`, can make an
  unpinned metadata endpoint advertise an attacker-controlled `resource`.

With `resource_audience: :resource`, the resource identifier is also the token
audience policy, and with DPoP it is the base of the URI a proof signs. Both
therefore require configuration that does not follow the request; see
[Audience policy](mcp_wiring.md#audience-policy) and
[The DPoP target URI](#the-dpop-target-uri). Origin and audience callbacks
resolve trusted configuration and never copy an unchecked request `Host`.

## What to pin

RFC 9728 keeps the resource server and its authorization server distinct, and
they are often different hosts, so there are two independent settings:

| Value | Option | Source |
| --- | --- | --- |
| `resource` and the challenge URL | `:base_url` / `:origin` | the resource server's own canonical origin |
| `authorization_servers` | `:config` issuer, `:issuer`, or `:authorization_servers` | the trusted authorization server |

`:base_url` and `:origin` accept a string, a `(Plug.Conn.t() -> String.t())`
function, or a `{Mod, :fun}` / `{Mod, :fun, args}` tuple (the conn is
prepended to `args`), resolved at request time. Once either option is present,
a blank, malformed, or non-binary result raises. It never falls back to the
request authority.

The issuer is advertised verbatim. Issuer identifiers are compared by exact
string match, so a trailing slash is preserved. On the resource origin a
trailing slash is trimmed before the path is joined.

### Metadata route

```elixir
defmodule MyAppWeb.Router do
  use Phoenix.Router
  use AttestoMCP.Router

  scope "/" do
    pipe_through :api

    attesto_mcp_protected_resource_metadata "/mcp",
      scopes: ["mcp:tools:call"],
      # pin the resource server origin (resource + well-known URL)
      base_url: "https://mcp.example.com",
      # pin the authorization server the client should use
      config: &MyApp.Attesto.config/0
  end
end
```

Route options are compiled, so pass a string, a remote capture
(`&Mod.fun/1`), or a `{Mod, :fun}` tuple for `:base_url`/`:origin`, not an
anonymous `fn`. The same applies to `:config`.

### Protected endpoint

Pin the same value on `AttestoMCP.Plug.ProtectResource` so the challenge URL
matches the served `resource`:

```elixir
plug AttestoMCP.Plug.ProtectResource,
  config: &MyApp.Attesto.config/0,
  resource_path: "/mcp",
  resource_audience: :resource,
  scopes: [AttestoMCP.Scopes.tools_call()],
  base_url: "https://mcp.example.com"
```

With the origin pinned, no canonical-host guard plug is needed in front of the
metadata routes: a spoofed `Host` or `X-Forwarded-Host` cannot change the
advertised `resource`, the challenge URL, or `authorization_servers`.

`:resource_metadata_url` overrides the derived challenge URL entirely,
including the pin. Behind a proxy, pin `:base_url` instead of passing a
`:resource_metadata_url` callback that reads the connection.

### Computing the origin

When the canonical origin is computed (multi-tenant, per-deployment
configuration), pass a capture instead of a literal:

```elixir
# lib/my_app/attesto.ex
def mcp_origin(_conn), do: MyApp.Config.canonical_url()

# router / plug
base_url: &MyApp.Attesto.mcp_origin/1
```

Metadata built from a callback is served with `Cache-Control: no-store`; a
static string allows `public, max-age=3600`.

## The DPoP target URI

A DPoP proof signs the URI of the request it was made for (`htu`, RFC 9449
§4.3), so a proof sent to one server cannot be replayed to another. On
`AttestoMCP.Plug.ProtectResource` and `AttestoMCP.Plug.Authenticate` the
expected `htu` is chosen in this order:

| Configuration | DPoP `htu` |
| --- | --- |
| explicit `:htu` callback | whatever the callback returns |
| `:base_url`/`:origin` pinned, no `:htu` | pinned origin + `conn.request_path` |
| `allow_dynamic_origin: true` with `:allowed_hosts`, no pin | request origin + `conn.request_path` when `Host` is in `:allowed_hosts`; any other `Host` is refused with 401 `invalid_token` |
| none of these, on a mount that accepts DPoP | initialization raises |

A mount accepts DPoP when `:replay_check` is set. Bearer-only mounts are
unaffected.

With a pin, the request's scheme, `Host`, and port are not consulted. A proof
made for another server is refused even when the sender puts that server's
name in `Host`, and a proof for the canonical URL verifies even though the
proxy forwarded the request over plain HTTP to an internal name.

A pinned value with a path prefix (`"https://example.com/tools"`) is joined
with `conn.request_path`, which is correct for a proxy that strips the prefix
before forwarding. When the application sees the full external path, keep the
prefix in `:resource_path` and pin the bare origin. Use an explicit `:htu`
when one endpoint answers on several origins or a proxy rewrites the path in
a way a prefix does not describe; build it from configured origins, not from
request headers.

`allow_dynamic_origin` is intended for local development endpoints that answer
on several hosts. It cannot be combined with `:base_url` or `:origin`.

`AttestoMCP.Plug.Authenticate.dpop_target_uri/2` returns the URI a mount
expects for a connection.

## Scopes in the challenge

`:challenge_scopes` defaults to `[]` on `AttestoMCP.Plug.ProtectResource` and
`AttestoMCP.Plug.Authenticate`, so the built-in 401 challenge omits `scope`
(RFC 6750 §3). Advertising the mount's required scopes can limit clients to
the route minimum, because they fall back to `scopes_supported` only when the
challenge omits `scope`. Pass an explicit list or callback in
`:challenge_scopes` to advertise scopes. See the MCP Authorization Scope
Selection Strategy for
[2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization#scope-selection-strategy)
and [2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization#scope-selection-strategy).

## Browser origins

For MCP Streamable HTTP, `AttestoMCP.Plug.Authenticate` and
`AttestoMCP.Plug.ProtectResource` validate the `Origin` header before
authentication, which prevents DNS rebinding.

- A request without `Origin` continues to authentication.
- A browser on the pinned resource origin can use the mount directly.
- For a browser served from a different origin, add its serialized origin to
  `:allowed_origins`, for example
  `allowed_origins: ["https://console.example.com"]`. Use the scheme, host,
  and optional port (RFC 6454 §6.2).
- A mount with no pin accepts only listed origins, except in dynamic mode
  with an allowed `Host`.
- Duplicate headers, `null`, malformed values, and unmatched origins receive
  403 with `Cache-Control: no-store`. A host `:send_error` hook receives the
  `forbidden_origin` error code; the default body is the plain text
  `forbidden origin`.

Discovery routes remain public.

## Without a pin

When no `:base_url` or `:origin` is configured, a metadata route derives its
`resource` from the connection (`conn.scheme`, `conn.host`, and `conn.port`),
and a Bearer-only mount derives its challenge URL the same way. That suits local development. The authorization server
still comes from explicit configuration, `resource_audience: :resource`
cannot be used, and a mount that accepts DPoP must set one of the options in
the table above.
