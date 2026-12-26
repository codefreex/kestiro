# frozen_string_literal: true

# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

require "erb"
require "net/http"
require "socket"
require_relative "core"

module Kestiro
  module Protect
    # The hooks sit in front of the calls an attacker wants to reach. Each one
    # does nothing unless a request is being handled.
    module Hooks
      WINDOWS = RUBY_PLATFORM.match?(/mswin|mingw/) ? "windows" : ""

      class << self
        attr_accessor :protector

        def check(kind, text = "", **call)
          protector&.check(kind, text, **call)
        end

        # A path, or nil for a file number or an open file.
        def file(*paths)
          return unless Current.get

          paths.each do |x|
            x = x.to_path if x.respond_to?(:to_path)
            check("file", x) if x.is_a?(String) && !x.empty?
          end
        end

        # The arguments of spawn, system, exec and popen.
        def program(args)
          return unless Current.get

          args = args.reject { |a| a.is_a?(Hash) }
          args = args[0].reject { |a| a.is_a?(Hash) } if args.length == 1 && args[0].is_a?(Array)
          args = args.map { |a| a.is_a?(Array) ? a[0] : a }
          if args.length == 1
            check("shell", args[0].to_s, platform: WINDOWS)
          elsif args.any?
            check("shell", args: args.map(&:to_s))
          end
        end

        def sql(text, dialect)
          check("sql", text, dialect: dialect) if text.is_a?(String) && Current.get
        end

        def web(url, resolved: [])
          check("web", url, resolved: resolved) if Current.get
        end

        def bracket(host)
          host.include?(":") && !host.start_with?("[") ? "[#{host}]" : host
        end

        # Looks at the address a new connection really has, before anything is
        # sent over it. A name can answer differently every time it is asked.
        def connected(socket, host)
          return unless Current.get && host.is_a?(String) && !host.empty?

          web("http://#{bracket(host)}/", resolved: [socket.remote_address.ip_address])
        rescue Blocked
          socket.close
          raise
        rescue SocketError, SystemCallError
          nil # the connection is gone already
        end

        def marshal(data)
          return unless Current.get && data.is_a?(String)

          # Every object in the text names its class.
          data.b.scan(/[oSuUCe][:"]?[\x00-\xff]([A-Z][A-Za-z0-9_:]{1,120})/n) { |(name)| check("deserialize", name, format: "ruby") }
        end
      end

      module Files
        %i[read binread readlines foreach write binwrite].each do |name|
          define_method(name) do |*args, **kw, &block|
            if args[0].is_a?(String) && args[0].start_with?("|") then Hooks.program([args[0][1..]])
            else Hooks.file(args[0])
            end
            super(*args, **kw, &block)
          end
        end

        def popen(*args, **kw, &block)
          Hooks.program(args)
          super
        end

        def copy_stream(from, to, *args)
          Hooks.file(*[from, to].grep(String))
          super
        end
      end

      module FileNames
        %i[delete unlink].each do |name|
          define_method(name) do |*args|
            Hooks.file(*args)
            super(*args)
          end
        end

        %i[rename symlink link].each do |name|
          define_method(name) do |from, to|
            Hooks.file(from, to)
            super(from, to)
          end
        end

        def truncate(path, size)
          Hooks.file(path)
          super
        end
      end

      module OpenFile
        def initialize(path, *args, **kw)
          Hooks.file(path)
          super
        end
      end

      module Directories
        %i[entries children foreach each_child mkdir rmdir delete unlink].each do |name|
          define_method(name) do |path, *args, **kw, &block|
            Hooks.file(path)
            super(path, *args, **kw, &block)
          end
        end
      end

      module Programs
        %i[system spawn exec].each do |name|
          define_method(name) do |*args, **kw|
            Hooks.program(args)
            super(*args, **kw)
          end
        end

        def `(command)
          Hooks.program([command])
          super
        end
      end

      module Open
        def open(name, *args, **kw, &block)
          if name.is_a?(String) && name.start_with?("|") then Hooks.program([name[1..]])
          elsif !name.respond_to?(:to_open) && !(name.is_a?(String) && name.match?(%r{\A[A-Za-z][A-Za-z0-9+.-]*://})) then Hooks.file(name)
          end
          super
        end
      end

      module Spawn
        def spawn(*args, **kw)
          Hooks.program(args)
          super
        end

        def exec(*args, **kw)
          Hooks.program(args)
          super
        end
      end

      module Connection
        def initialize(host = nil, *args, **kw)
          super
          Hooks.connected(self, host)
        end
      end

      module SocketTcp
        def tcp(host, *args, **kw)
          return super(host, *args, **kw).tap { |s| Hooks.connected(s, host) } unless block_given?

          super(host, *args, **kw) do |s|
            Hooks.connected(s, host)
            yield s
          end
        end
      end

      module Http
        def request(req, body = nil, &block)
          return super unless Current.get

          Hooks.web("#{use_ssl? ? 'https' : 'http'}://#{Hooks.bracket(address)}:#{port}#{req.path}")
          r = super
          Hooks.protector.redirected(address, r["location"]) if r.code.to_s.start_with?("3")
          r
        end
      end

      module TemplateText
        def initialize(text = nil, *args, **kw, &block)
          Hooks.check("template", text) if text.is_a?(String) && Current.get
          super
        end
      end

      module Objects
        def load(data, *args, **kw)
          Hooks.marshal(data)
          super
        end

        def restore(data, *args, **kw)
          Hooks.marshal(data)
          super
        end
      end

      module Yaml
        def unsafe_load(yaml, **kw)
          Hooks.check("deserialize", yaml, format: "yaml") if yaml.is_a?(String) && Current.get
          super
        end
      end

      module OldYaml
        def load(yaml, *args, **kw)
          Hooks.check("deserialize", yaml, format: "yaml") if yaml.is_a?(String) && Current.get
          super
        end
      end

      # Methods of a database driver that take a statement as argument number
      # at.
      def self.statements(owner, names, dialect, at = 0)
        names = names.select { |n| owner.method_defined?(n) }
        owner.prepend(Module.new do
          names.each do |name|
            define_method(name) do |*args, **kw, &block|
              Hooks.sql(args[at], dialect)
              super(*args, **kw, &block)
            end
          end
        end)
      end

      # What is watched once its library is loaded.
      LATER = {
        "PG::Connection" => lambda do |c|
          statements(c, %i[exec query async_exec async_query sync_exec exec_params async_exec_params sync_exec_params send_query send_query_params], "postgres")
          statements(c, %i[prepare async_prepare sync_prepare send_prepare], "postgres", 1)
        end,
        "Mysql2::Client" => ->(c) { statements(c, %i[query prepare], "mysql") },
        "Trilogy" => ->(c) { statements(c, %i[query], "mysql") },
        "SQLite3::Database" => ->(c) { statements(c, %i[execute execute2 execute_batch execute_batch2 query prepare], "sqlite") },
        "TinyTds::Client" => ->(c) { statements(c, %i[execute], "mssql") },
        "Erubi::Engine" => ->(c) { c.prepend(TemplateText) },
        "Haml::Engine" => ->(c) { c.prepend(TemplateText) },
        "Slim::Engine" => ->(c) { c.prepend(TemplateText) },
        "Excon::Connection" => lambda do |c|
          c.prepend(Module.new do
            def request(params = {}, &block)
              d = data.merge(params)
              Hooks.web("#{d[:scheme]}://#{Hooks.bracket(d[:host].to_s)}:#{d[:port]}#{d[:path]}") if d[:host]
              r = super
              Hooks.protector.redirected(d[:host], r.headers["Location"]) if r.respond_to?(:status) && r.status.to_s.start_with?("3")
              r
            end
          end)
        end,
        "Ethon::Easy" => lambda do |c|
          c.prepend(Module.new do
            def perform
              Hooks.web(url.to_s) if url
              super
            end
          end)
        end
      }

      # Puts hooks into libraries that were loaded since the last request.
      def self.pending(protector)
        return if (@waiting ||= LATER.keys).empty?

        @waiting = @waiting.reject do |name|
          next false unless Object.const_defined?(name)

          LATER[name].call(Object.const_get(name))
          true
        rescue StandardError, LoadError => e # an unknown version must not break the app
          protector.log("#{name} is not watched: #{e.message}")
          true
        end
      end

      def self.install(protector)
        return if self.protector

        self.protector = protector
        IO.singleton_class.prepend(Files)
        File.singleton_class.prepend(FileNames)
        File.prepend(OpenFile)
        Dir.singleton_class.prepend(Directories)
        # Inside every object these methods are private, as Ruby has them.
        Kernel.prepend(*[Programs, Open].map { |m| m.clone.tap { |c| c.send(:private, *c.instance_methods(false)) } })
        Kernel.singleton_class.prepend(Programs, Open)
        Process.singleton_class.prepend(Spawn)
        TCPSocket.prepend(Connection)
        Socket.singleton_class.prepend(SocketTcp)
        Net::HTTP.prepend(Http)
        ERB.prepend(TemplateText)
        Marshal.singleton_class.prepend(Objects)
        require "yaml"
        Psych.singleton_class.prepend(Psych.respond_to?(:unsafe_load) ? Yaml : OldYaml)
        pending(protector)
      end
    end
  end
end
