# frozen_string_literal: true

require_relative "test_helper"

class TestPKCS8NativeOID < Minitest::Test
  def test_native_encoder_rejects_embedded_nul_in_oid
    valid = PQCrypto.__send__(:native_pkcs8_private_key_info_to_der, "1.2.3", "key")
    refute_empty valid

    assert_raises(ArgumentError) do
      PQCrypto.__send__(:native_pkcs8_private_key_info_to_der, "1.2.3\0other", "key")
    end
  end
end
