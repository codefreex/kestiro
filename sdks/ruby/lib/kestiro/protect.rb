# frozen_string_literal: true

# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

require_relative "protect/core"
require_relative "protect/hooks"
require_relative "protect/rack"

module Kestiro
  # Watches a Ruby app from the inside. In Rails the gem starts by itself. In
  # any other Rack app, put this at the top of config.ru:
  #
  #   require "kestiro/protect"
  #   use Kestiro::Protect::Middleware
  module Protect
    class << self
      # Starts the library once and returns it.
      def protect(**options)
        return @protector if @protector

        @protector = Protector.new(**options)
        Hooks.install(@protector) unless @protector.off
        @protector
      end

      # Names the signed-in user in the events of this request.
      def user=(user)
        rq = Current.get
        rq.user = user.to_s[0, 200] if rq
      end

      # Whether Stop agents is on.
      def stopped?
        !@protector.nil? && @protector.config.stopped
      end
    end
  end
end

require_relative "protect/railtie" if defined?(Rails::Railtie)
