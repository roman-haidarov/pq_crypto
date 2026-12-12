# frozen_string_literal: true

require_relative "test_helper"

class TestSecretLifetimeSafety < Minitest::Test
  def test_hybrid_kem_wipe_releases_expanded_secret_key_immediately
    keypair = PQCrypto::HybridKEM.generate
    encapsulation = keypair.public_key.encapsulate

    assert_equal encapsulation.shared_secret, keypair.secret_key.decapsulate(encapsulation.ciphertext)
    expanded_key = keypair.secret_key.instance_variable_get(:@expanded_key)
    refute_nil expanded_key

    keypair.secret_key.wipe!
    assert_nil keypair.secret_key.instance_variable_get(:@expanded_key)

    assert_raises(PQCrypto::Error) do
      PQCrypto.__send__(:native_hybrid_kem_decapsulate_expanded_object, encapsulation.ciphertext, expanded_key)
    end
  end

  def test_hybrid_kem_public_decapsulation_rejects_wiped_key
    keypair = PQCrypto::HybridKEM.generate
    encapsulation = keypair.public_key.encapsulate
    keypair.secret_key.wipe!

    assert_raises(PQCrypto::InvalidKeyError) do
      keypair.secret_key.decapsulate(encapsulation.ciphertext)
    end
  end

  def test_hybrid_kem_concurrent_decapsulate_and_wipe_never_return_wrong_secret
    keypair = PQCrypto::HybridKEM.generate
    encapsulation = keypair.public_key.encapsulate
    key_bytes = keypair.secret_key.to_bytes
    ciphertext = encapsulation.ciphertext
    expected_secret = encapsulation.shared_secret

    80.times do |index|
      secret_key = PQCrypto::HybridKEM.secret_key_from_bytes(:ml_kem_768_x25519_xwing, key_bytes)
      secret_key.decapsulate(ciphertext) if index.even?

      ready = Queue.new
      worker = Thread.new do
        ready << true
        begin
          secret_key.decapsulate(ciphertext)
        rescue PQCrypto::Error
          nil
        end
      end
      ready.pop
      Thread.pass
      secret_key.wipe!
      actual_secret = worker.value

      assert_equal expected_secret, actual_secret if actual_secret
      assert_raises(PQCrypto::InvalidKeyError) { secret_key.decapsulate(ciphertext) }
    end
  ensure
    PQCrypto.secure_wipe(key_bytes) if key_bytes
  end

  def test_hybrid_kem_wipe_between_key_lookup_and_native_call_raises_invalid_key
    keypair = PQCrypto::HybridKEM.generate
    ciphertext = keypair.public_key.encapsulate.ciphertext
    secret_key = keypair.secret_key
    secret_key.singleton_class.prepend(Module.new do
      def expanded_key_for_native
        key = super
        wipe!
        key
      end
    end)

    assert_raises(PQCrypto::InvalidKeyError) { secret_key.decapsulate(ciphertext) }
  end

  def test_hybrid_kem_native_decapsulate_converts_to_str_ciphertext
    keypair = PQCrypto::HybridKEM.generate
    encapsulation = keypair.public_key.encapsulate
    keypair.secret_key.decapsulate(encapsulation.ciphertext)
    expanded = keypair.secret_key.instance_variable_get(:@expanded_key)
    ciphertext = Object.new
    ciphertext.define_singleton_method(:to_str) { encapsulation.ciphertext.dup }

    shared_secret = PQCrypto.__send__(:native_hybrid_kem_decapsulate_expanded_object, ciphertext, expanded)

    assert_equal encapsulation.shared_secret, shared_secret
  end

  def test_kem_secret_key_equality_does_not_call_public_to_bytes_copy
    secret_key = PQCrypto::KEM.generate(:ml_kem_768).secret_key
    secret_key.define_singleton_method(:to_bytes) { raise "to_bytes should not be used for equality" }

    assert_equal secret_key, secret_key
  end

  def test_signature_secret_key_equality_does_not_call_public_to_bytes_copy
    secret_key = PQCrypto::Signature.generate(:ml_dsa_65).secret_key
    secret_key.define_singleton_method(:to_bytes) { raise "to_bytes should not be used for equality" }

    assert_equal secret_key, secret_key
  end
end
