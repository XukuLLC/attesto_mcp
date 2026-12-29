# Post-quantum verification on an MCP resource server

MCP adds no cryptosystem of its own. `attesto_mcp` delegates token and DPoP
verification to `attesto` (`>= 2.41.0`) and uses its registered signing
algorithms and explicit policy.

The defaults are classical: `post_quantum_signatures` defaults to `false`, and
RFC 9728 `dpop_signing_alg_values_supported` advertises only classical
algorithms. An MCP resource server accepts RFC 9964 ML-DSA access tokens and
ML-DSA DPoP proofs only after the host opts in. The opt-in does not extend the
FAPI 2.0 algorithm allowlist or widen FAPI client-authentication policy.

## Runtime baseline

1. Run patched Erlang/OTP 28.5 or later linked to OpenSSL 3.5 or later, staying
   on or above the security patch floor in `SECURITY.md`.
2. Verify runtime ML-DSA capabilities with the `attesto` audit task before
   enabling verification:

   ```console
   mix attesto.crypto.audit
   mix attesto.crypto.audit --keystore MyApp.Attesto.Keystore
   ```

   Confirm the output lists the ML-DSA parameter set your authorization server
   will sign with (`ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87`).
3. Prefer TLS 1.3 with RFC 10024 `X25519MLKEM768` at your TLS terminator or
   load balancer. Transport key agreement is separate from JWT and DPoP
   signatures.

See the core
[Attesto post-quantum deployment guide](https://github.com/XukuLLC/attesto/blob/main/guides/post_quantum.md)
for key generation (`mix attesto.mldsa.generate`), `Attesto.Keystore.StaticAKP`,
and authorization-server rollout details.

## Opting in at the resource boundary

You can opt in on the `Attesto.Config` passed to the plug or per mount on
`AttestoMCP.Plug.ProtectResource` / `AttestoMCP.Plug.Authenticate`. Both forms
govern ML-DSA access-token verification (against
`Attesto.Config.access_token_keystore/1`) and ML-DSA DPoP proof verification
through the same explicit switch.

### Whole-config opt-in

Set `post_quantum_signatures: true` on the `Attesto.Config` returned by your
config callback:

```elixir
defmodule MyApp.Attesto do
  def config do
    Attesto.Config.new(
      issuer: "https://auth.example.com",
      audience: "https://mcp.example.com/mcp",
      keystore: MyApp.Attesto.ClassicalKeystore,
      access_token_keystore: Attesto.Keystore.StaticAKP,
      principal_kinds: MyApp.Attesto.principal_kinds(),
      post_quantum_signatures: true
    )
  end
end
```

Wire `AttestoMCP.Plug.ProtectResource` as usual (see
[Wiring an MCP server](mcp_wiring.md)).
The same config works for both `ProtectResource.init/1` (`call/2`) and the
two-phase `ProtectResource.prepare/1` -> `authenticate/2` -> `authorize/3`
boundary:

```elixir
pipeline :mcp do
  plug AttestoMCP.Plug.ProtectResource,
    config: &MyApp.Attesto.config/0,
    replay_check: &MyApp.DPoPReplay.check_and_record/2,
    resource_path: "/mcp",
    base_url: "https://mcp.example.com",
    resource_audience: :resource,
    scopes: [AttestoMCP.Scopes.tools_call()]
end
```

### Per-mount opt-in or opt-out

When one Phoenix host shares a single `Attesto.Config` across multiple
endpoints, pass `:post_quantum_signatures` directly on
`AttestoMCP.Plug.ProtectResource` or `AttestoMCP.Plug.Authenticate`:

```elixir
# Shared config stays classical (post_quantum_signatures: false by default)
pipeline :mcp_pq do
  plug AttestoMCP.Plug.ProtectResource,
    config: {MyApp.Attesto, :config},
    replay_check: &MyApp.DPoPReplay.check_and_record/2,
    resource_path: "/mcp/pq",
    base_url: "https://mcp.example.com",
    resource_audience: :resource,
    scopes: [AttestoMCP.Scopes.tools_call()],
    post_quantum_signatures: true
end
```

Setting `post_quantum_signatures: false` on a mount likewise keeps that mount
classical even when the shared `Attesto.Config` has
`post_quantum_signatures: true`.

`ProtectResource.init/1` and `Authenticate.init/1` validate that
`:post_quantum_signatures` is a boolean (raising `ArgumentError` otherwise),
require `:config` to resolve to an `Attesto.Config` struct, and emit no
closures so the plug works under `plug_init_mode: :compile`.

## Coordinated rollover from RS256 to ML-DSA

Deploy verification on every MCP resource server before the authorization
server switches its access-token signer:

1. Publish: the authorization server keeps its classical signing key primary
   and adds the ML-DSA public AKP JWK to `Attesto.Keystore.Static`
   (`verification_jwks`) and its published JWKS. Resource servers fetch and
   retain the overlapping key set while keeping `post_quantum_signatures: false`.
2. Verify, resource servers first: set `post_quantum_signatures: true` on
   each MCP resource server. During overlap, `ProtectResource` accepts both
   classical tokens and ML-DSA tokens verified by trusted keys in the keystore.
3. Sign: the authorization server configures `Attesto.Keystore.StaticAKP`
   as `access_token_keystore` with the outgoing classical public PEM retained in
   `verification_pems`, while keeping the general `keystore` classical so ID
   tokens, JARM, logout tokens, and signed introspection stay classical unless
   a client registered otherwise.
4. Retire: remove the outgoing classical verification key only after token
   lifetime, clock skew, JWKS cache TTL, and rollback windows have elapsed.

If a resource server still runs with `post_quantum_signatures: false`, it
refuses ML-DSA access tokens with HTTP 401 (`invalid_token`) and ML-DSA DPoP
proofs with HTTP 401 (`invalid_dpop_proof`), even when the ML-DSA public key is
already loaded in its keystore.

## Protected Resource Metadata

How `AttestoMCP.Metadata.protected_resource/1` and `/3` populate
`dpop_signing_alg_values_supported` depends on whether `:authenticate` is
supplied:

- With `:authenticate`: pass the option list given to
  `AttestoMCP.Plug.ProtectResource` or `AttestoMCP.Plug.Authenticate`. When
  that mount accepts DPoP, `dpop_signing_alg_values_supported` uses the same
  effective post-quantum policy as the mount (`config.post_quantum_signatures`
  with any per-mount `:post_quantum_signatures` override applied), so the
  advertised list matches the `algs` parameter in the mount's
  `WWW-Authenticate` DPoP challenges. Setting `post_quantum_signatures: false`
  on a mount keeps its metadata classical even when `config` has
  `post_quantum_signatures: true`; setting `post_quantum_signatures: true` on a
  mount advertises supported ML-DSA algorithms even when `config` stays
  classical. When the mount does not accept DPoP, the member is omitted.
- Without `:authenticate`: `dpop_signing_alg_values_supported` defaults to
  classical algorithms (`Attesto.DPoP.allowed_algs/0`) because `:config` on
  `protected_resource/3` supplies only `authorization_servers`. Pass
  `:authenticate` to derive from the mount, or pass
  `:dpop_signing_alg_values_supported` explicitly to override the default:

```elixir
attesto_mcp_protected_resource_metadata "/mcp/pq",
  scopes: [AttestoMCP.Scopes.tools_call()],
  config: {MyApp.Attesto, :config},
  base_url: "https://mcp.example.com",
  authenticate: [
    config: {MyApp.Attesto, :config},
    replay_check: &MyApp.DPoPReplay.check_and_record/2,
    post_quantum_signatures: true
  ]
```

## Testing your MCP pipeline

`AttestoMCP.Test.Factory` and `AttestoMCP.Test.DPoPAssertions` support ML-DSA
access tokens and ML-DSA DPoP proofs while leaving classical defaults unchanged.
Generate an ML-DSA key pair with `Attesto.MLDSA.generate_key/2` (or
`AttestoMCP.Test.Factory.dpop_jwk/1`), pass `:access_token_jwk` to
`AttestoMCP.Test.Factory.config/1` to configure `Attesto.Keystore.StaticAKP`
with automatic `ExUnit.Callbacks.on_exit/1` cleanup, and opt in explicitly:

```elixir
defmodule MyAppWeb.MCPPostQuantumAuthTest do
  use ExUnit.Case, async: false
  import AttestoMCP.Test.DPoPAssertions

  alias AttestoMCP.Plug.ProtectResource
  alias AttestoMCP.Scopes
  alias AttestoMCP.Test.{DPoPReplay, Factory}

  test "ProtectResource verifies ML-DSA access tokens and ML-DSA DPoP proofs after opt-in" do
    {:ok, access_token_jwk} = Attesto.MLDSA.generate_key("ML-DSA-65")
    proof_key = Factory.dpop_jwk("ML-DSA-65")

    config =
      Factory.config(
        access_token_jwk: access_token_jwk,
        post_quantum_signatures: true
      )

    opts =
      ProtectResource.init(
        config: config,
        resource_audience: Factory.htu(),
        htu: &Factory.htu/1,
        replay_check: DPoPReplay.callback(),
        scopes: [Scopes.tools_call()]
      )

    plug = fn conn -> ProtectResource.call(conn, opts) end

    assert_dpop_bound_bearer_rejected(plug, config,
      jwk: proof_key,
      scopes: [Scopes.tools_call()]
    )

    assert_dpop_proof_accepted(plug, config,
      jwk: proof_key,
      post_quantum: true,
      scopes: [Scopes.tools_call()]
    )
  end
end
```

Also include negative tests with `post_quantum_signatures: false` (the default)
confirming your endpoint refuses ML-DSA access tokens and ML-DSA DPoP proofs
until explicitly opted in.
