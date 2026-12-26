# frozen_string_literal: true

# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

require "openssl"

module Kestiro
  module Protect
    # Checks Ed25519 signatures with Ruby's own OpenSSL.
    module Ed25519
      # The fixed start of a public key file for this kind of key.
      PREFIX = ["302a300506032b6570032100"].pack("H*").freeze

      def self.verify(key, message, sig)
        return false if key.bytesize != 32 || sig.bytesize != 64

        OpenSSL::PKey.read(PREFIX + key).verify(nil, sig, message)
      rescue OpenSSL::PKey::PKeyError
        false
      end
    end
  end
end
