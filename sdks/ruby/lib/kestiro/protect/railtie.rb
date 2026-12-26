# frozen_string_literal: true

# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

module Kestiro
  module Protect
    # Starts the library in a Rails app, in front of everything else.
    class Railtie < Rails::Railtie
      initializer "kestiro.protect", before: :build_middleware_stack do |app|
        p = Protect.protect(log: ->(message) { Rails.logger&.info(message) })
        app.middleware.insert_before(0, Middleware, p) unless p.off
      end
    end
  end
end
