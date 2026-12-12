module Rpush
  module Daemon
    module TlsContext
      HYBRID_KEY_EXCHANGE_GROUPS = 'X25519MLKEM768:X25519:prime256v1:secp384r1'.freeze

      def self.verified
        ctx = OpenSSL::SSL::SSLContext.new
        ctx.verify_mode = OpenSSL::SSL::VERIFY_PEER
        ctx.verify_hostname = true
        ctx.cert_store = OpenSSL::SSL::SSLContext::DEFAULT_CERT_STORE
        ctx.min_version = OpenSSL::SSL::TLS1_2_VERSION
        prefer_hybrid_key_exchange(ctx)
        ctx
      end

      def self.prefer_hybrid_key_exchange(ctx)
        ctx.ecdh_curves = HYBRID_KEY_EXCHANGE_GROUPS
      rescue OpenSSL::SSL::SSLError, NoMethodError, ArgumentError # rubocop:disable Lint/SuppressedException
        # Linked OpenSSL has no ML-KEM hybrid group; keep its default groups.
      end
    end
  end
end
