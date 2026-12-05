defmodule AttestoMCP.Test.FactoryTest do
  @moduledoc false
  use ExUnit.Case, async: false

  alias Attesto.Key
  alias Attesto.Keystore.Static
  alias Attesto.Keystore.StaticAKP
  alias Attesto.MLDSA
  alias AttestoMCP.Test.Factory

  setup do
    previous = Application.fetch_env(:attesto, Static)
    previous_akp = Application.fetch_env(:attesto, StaticAKP)

    on_exit(fn ->
      restore_env(Static, previous)
      restore_env(StaticAKP, previous_akp)
    end)

    :ok
  end

  test "config leaves application state unchanged when called outside an ExUnit test process" do
    sentinel = [signing_pem: "existing"]
    Application.put_env(:attesto, Static, sentinel)

    result =
      Task.async(fn ->
        try do
          Factory.config()
          :returned
        rescue
          error in ArgumentError -> {:raised, error}
        end
      end)
      |> Task.await()

    assert {:raised, %ArgumentError{}} = result
    assert Application.fetch_env(:attesto, Static) == {:ok, sentinel}
  end

  test "config restores an existing static-keystore setting on exit" do
    sentinel = [signing_pem: "existing"]
    Application.put_env(:attesto, Static, sentinel)

    on_exit(fn -> assert Application.fetch_env(:attesto, Static) == {:ok, sentinel} end)

    assert %Attesto.Config{} = Factory.config()
    refute Application.get_env(:attesto, Static) == sentinel
  end

  test "config deletes its static-keystore setting on exit when none existed" do
    Application.delete_env(:attesto, Static)

    on_exit(fn -> assert Application.fetch_env(:attesto, Static) == :error end)

    assert %Attesto.Config{} = config = Factory.config()
    refute config.post_quantum_signatures
    assert config.access_token_keystore == nil
    assert {:ok, _fixture_config} = Application.fetch_env(:attesto, Static)
  end

  test "config rejects malformed :access_token_jwk without mutating keystore settings" do
    Application.delete_env(:attesto, Static)
    Application.delete_env(:attesto, StaticAKP)

    assert_raise ArgumentError, ~r/:access_token_jwk must be a private RFC 9964 AKP JWK/, fn ->
      Factory.config(access_token_jwk: %{"kty" => "AKP", "alg" => "ML-DSA-44"})
    end

    assert Application.fetch_env(:attesto, Static) == :error
    assert Application.fetch_env(:attesto, StaticAKP) == :error
  end

  test "config supports :access_token_jwk and restores StaticAKP on exit" do
    case MLDSA.generate_key("ML-DSA-44") do
      {:ok, private_jwk} ->
        assert_raise ArgumentError, ~r/:access_token_jwk must be a private RFC 9964 AKP JWK/, fn ->
          Factory.config(access_token_jwk: Key.public_map(private_jwk))
        end

        assert_raise ArgumentError, ~r/cannot be combined with access_token_keystore/, fn ->
          Factory.config(access_token_jwk: private_jwk, access_token_keystore: Static)
        end

        sentinel = [signing_jwk: %{"kty" => "AKP"}]
        static_sentinel = [signing_pem: "unchanged"]
        Application.put_env(:attesto, Static, static_sentinel)
        Application.put_env(:attesto, StaticAKP, sentinel)

        outside =
          Task.async(fn ->
            try do
              Factory.config(access_token_jwk: private_jwk)
              :returned
            rescue
              error in ArgumentError -> {:raised, error}
            end
          end)
          |> Task.await()

        assert {:raised, %ArgumentError{}} = outside
        assert Application.fetch_env(:attesto, Static) == {:ok, static_sentinel}
        assert Application.fetch_env(:attesto, StaticAKP) == {:ok, sentinel}

        on_exit(fn ->
          assert Application.fetch_env(:attesto, Static) == {:ok, static_sentinel}
          assert Application.fetch_env(:attesto, StaticAKP) == {:ok, sentinel}
        end)

        config = Factory.config(access_token_jwk: private_jwk, post_quantum_signatures: true)
        assert config.keystore == Static
        assert config.access_token_keystore == StaticAKP
        assert config.post_quantum_signatures

      {:error, reason} ->
        assert reason in [:generation_failed, :unsupported]
    end
  end

  test "self_signed_cert_der uses P-256 and an ECDSA SHA-256 signature" do
    certificate = Factory.self_signed_cert_der() |> :public_key.pkix_decode_cert(:otp)
    {:OTPCertificate, tbs, {:SignatureAlgorithm, signature_oid, _parameters}, _signature} = certificate

    {:OTPTBSCertificate, _version, _serial, {:SignatureAlgorithm, ^signature_oid, _}, _issuer, _validity, _subject,
     subject_public_key_info, _issuer_uid, _subject_uid, _extensions} = tbs

    assert signature_oid == {1, 2, 840, 10_045, 4, 3, 2}

    assert {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, {1, 2, 840, 10_045, 2, 1}, _}, _key} =
             subject_public_key_info
  end

  defp restore_env(key, {:ok, config}), do: Application.put_env(:attesto, key, config)
  defp restore_env(key, :error), do: Application.delete_env(:attesto, key)
end
