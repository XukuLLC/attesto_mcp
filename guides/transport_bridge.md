# Bridging an existing `anubis_mcp` server

A host whose MCP transport already runs on the `anubis_mcp` library can keep
that transport and put the `attesto_mcp` plugs in front of it. This guide
covers the `AttestoMCP.Anubis` bridge, which hands the verified identity to
that library, and two optional infrastructure adapters.

For a new server, use
[`attesto_mcp_server`](https://hexdocs.pm/attesto_mcp_server). The bridge and
adapters are compatibility integrations, not prerequisites for `attesto_mcp`
or `attesto_mcp_server`.

Everything here is compile-guarded on its optional dependency (`anubis_mcp`
1.7 or later, `ecto`, `horde`), so a host that does not use it never compiles
it and never pulls those packages into its closure.

## What the bridge covers

The bridge runs inside host callbacks. With `anubis_mcp` 2.0, the transport
handles initialization, GET/SSE, DELETE, and persisted-session recovery before
any host callback, and its normal HTTP recovery path does not restore saved
frame assigns. The bridge therefore:

- gives callbacks the verified subject, scopes, and claims;
- binds the first identity a callback sees to the live session and rejects a
  different issuer, subject, or OAuth client on a later callback;
- cannot bind the original initializer, and cannot protect those transport
  and recovery operations.

The HTTP plug still authenticates every request, including those operations.
What the bridge lacks is the check that the caller of such an operation owns
the session it addresses. A host that requires complete session isolation
uses `attesto_mcp_server`.

The bridge adds no application authorization policy such as role, tenant, or
tool-visibility rules.

## Wiring the bridge

Protect the HTTP endpoint with `AttestoMCP.Plug.ProtectResource`, leave the
transport's own authorization validator disabled, and project the verified
context into the frame:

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
```

```elixir
# In the MCP server module. init/2 is the first host callback for a new live
# frame; it is not the transport-level protocol initializer.
def init(_client_info, frame) do
  {:ok, AttestoMCP.Anubis.put_auth(frame)}
end

def handle_request(request, frame) do
  frame = AttestoMCP.Anubis.put_auth(frame)
  # The frame now carries the verified subject, scopes, claims, and a
  # session-owner marker.
end
```

Call `put_auth/1` from `init/2` and from every later callback that uses the
authenticated frame.

The HTTP transport copies `conn.assigns` into `frame.assigns`, so the
`:attesto_context` map the plug assigned is available there. `put_auth/1`
projects it into `frame.context.auth`, where the library's own authorization
helpers (`Frame.scopes/1`, `Frame.has_scope?/2`, the `tools/list` visibility
filter) read it:

- If `frame.context.auth` is already set, it is not overwritten, and the
  verified context is still checked against the session owner.
- If `frame.assigns` has no context (an unauthenticated request, the stdio
  transport, or the plug did not run), the frame is returned unchanged.
- `put_auth/2` takes `:context_key` when the plug was configured with a
  different assign key.

A mismatched owner raises `AttestoMCP.Anubis.SessionOwnerMismatchError`. The
transport reports that as a failed request or session, not as an OAuth 401 or
403. The same error is raised when the verified identity has neither a
subject nor a client identifier.

## Postgres session store

`AttestoMCP.Anubis.SessionStore.Ecto` implements
`Anubis.Server.Session.Store` against an `Ecto.Repo`, for a deployment that
runs Postgres and not Redis. Persisting the session record lets a client
reconnect with its `Mcp-Session-Id` after a deploy without repeating protocol
initialization. Under `anubis_mcp` 2.0's normal Streamable HTTP recovery path
only initialization metadata is recovered; the saved frame and its assigns
are not restored.

`mix attesto_mcp.install.sessions --repo MyApp.Repo` adds the configuration
below; add `--registry` to also add the `horde` dependency.

```elixir
# config/config.exs
config :anubis_mcp, :session_store,
  enabled: true,
  adapter: AttestoMCP.Anubis.SessionStore.Ecto,
  repo: MyApp.Repo,
  ttl: to_timeout(minute: 30)
```

The repo can also be set as `config :attesto_mcp, repo: MyApp.Repo`. Create
the `attesto_mcp_anubis_sessions` table with:

```bash
mix attesto_mcp.gen.session_migration --repo MyApp.Repo
```

Operational notes:

- The store starts no process. Every callback is a repo query.
- Postgres has no key TTL. Expired rows are removed when `load/2` finds one
  and by `cleanup_expired/1`, which the host calls on a schedule.
- Session identifiers are restricted to 1–255 visible ASCII bytes. A
  malformed identifier never reaches the repo.
- State is sanitized to JSON-encodable values before it is written, using the
  JSON library configured for Postgrex (Jason by default). If the repo uses
  another library, set it as `:json_library` in the `:session_store`
  configuration.
- A failed write or read logs `MCP session persistence failed` at error level
  and returns an error to the transport without raising.

### What is persisted

The transport persists frame assigns. Implement the server module's
`serialize_assigns/1` callback to limit what is written, even though the
normal recovery path does not restore those assigns. Keep only non-sensitive
application values that another supported or custom path reads. Remove raw
token claims, tokens, principals, the session-owner marker, and request-only
assigns.

Do not share one session table across independently trusted servers. The
store callbacks carry no server namespace, so the table is application-wide.

### Upgrading the Anubis Ecto session table

The store uses the table `attesto_mcp_anubis_sessions`. Releases before 2.0.0
used `attesto_mcp_sessions`, which conflicts with the different session schema
generated by `attesto_mcp_server`.

For a fresh installation, run `mix attesto_mcp.gen.session_migration` and use
the generated migration.

For an existing store:

1. Confirm that the old table has the columns `session_id`, `state`, and
   `expires_at` and does not have the `attesto_mcp_server` columns `namespace`
   and `record`.
2. Stop every old application node that can write sessions. The old and new
   library versions address different table names and cannot write
   concurrently.
3. Run a reversible rename migration like the one below.
4. Start only upgraded nodes after the migration completes.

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

If `attesto_mcp_sessions` has `namespace` and `record` columns, it belongs to
`attesto_mcp_server`. Leave it in place and generate the new table. Adapt the
SQL identifiers if an older host migration assigned custom names.

`mix attesto_mcp.gen.session_migration` refuses to generate a second table
when it finds the former migration file in the migrations directory.

## Horde session registry

`AttestoMCP.Anubis.Registry.Horde` implements `Anubis.Server.Registry` on
`Horde.Registry`. The library's bundled `:pg` registry already routes
requests to live sessions across connected nodes; this adapter is for hosts
that also want Horde's CRDT-backed, cluster-wide unique ownership of session
names.

```elixir
{MyApp.MCP.Server,
 transport: :streamable_http,
 registry: {AttestoMCP.Anubis.Registry.Horde, []}
 # ...
}
```

Cluster membership uses `members: :auto`. Connect the nodes with a clustering
library such as `libcluster`.

See `AttestoMCP.Anubis`, `AttestoMCP.Anubis.SessionStore.Ecto`, and
`AttestoMCP.Anubis.Registry.Horde` for the full contracts.
