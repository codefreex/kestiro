# frozen_string_literal: true

# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

require "stringio"
require_relative "core"

module Kestiro
  module Protect
    # Checks each request of a Rack app: Rails, Sinatra, Hanami and others.
    class Middleware
      def initialize(app, protector = nil)
        @app = app
        @p = protector || Protect.protect
      end

      def call(env)
        p = @p
        return @app.call(env) if p.off || p.config.off || env.key?("kestiro.request")

        Hooks.pending(p)
        rq = env["kestiro.request"] = request(env, p.config.max_body)
        answer = p.refuse(rq)
        return refusal(answer) if answer

        Current.with(rq) do
          result = begin
            @app.call(env)
          rescue Blocked
            next refusal(p.blocked_answer(rq, rq.stop))
          end
          begin
            # The server sends such a file after the app is done.
            p.check("file", result[2].to_path) if result[2].respond_to?(:to_path)
          rescue Blocked
            nil # answered below
          end
          if rq.stop && (result[0].to_i >= 500 || result[2].respond_to?(:to_path))
            # The framework turned our refusal into a server error.
            result[2].close if result[2].respond_to?(:close)
            next refusal(p.blocked_answer(rq, rq.stop))
          end
          streams?(result[2]) ? [result[0], result[1], Body.new(result[2], rq)] : result
        end
      end

      private

      def streams?(body)
        body.respond_to?(:each) && !body.respond_to?(:to_ary) && !body.respond_to?(:to_path) && !body.respond_to?(:call)
      end

      def refusal(answer)
        [403, { "content-type" => answer[0], "content-length" => answer[1].bytesize.to_s, "cache-control" => "no-store" }, [answer[1]]]
      end

      def request(env, limit)
        headers = {}
        env.each { |k, v| headers[k[5..].tr("_", "-").downcase] = v if k.start_with?("HTTP_") && v.is_a?(String) }
        headers["content-type"] = env["CONTENT_TYPE"].to_s
        # A server decodes the path before the app sees it. The raw form shows
        # how it was sent.
        raw = env["REQUEST_URI"].to_s.sub(%r{\Ahttps?://[^/?]*}i, "").partition("?")[0]
        raw = env["SCRIPT_NAME"].to_s + env["PATH_INFO"].to_s unless raw.start_with?("/")
        Request.new(env["REQUEST_METHOD"].to_s, raw, env["QUERY_STRING"].to_s, headers, env["REMOTE_ADDR"], body(env, limit))
      end

      def body(env, limit)
        input = env["rack.input"]
        length = env["CONTENT_LENGTH"].to_i
        return "" if input.nil? || (length.zero? && env["HTTP_TRANSFER_ENCODING"].to_s.empty?)

        b = (input.read(limit) || "").b
        if input.respond_to?(:rewind)
          input.rewind # Rack 2, and servers that keep the whole body
        else
          whole = b.bytesize < limit || length == b.bytesize
          env["rack.input"] = whole ? StringIO.new(b) : Rest.new(b, input)
        end
        b
      end

      # The part of a body that was read already, then the rest of it.
      class Rest
        def initialize(head, stream)
          @head = StringIO.new(head)
          @stream = stream
        end

        def read(length = nil, buffer = nil)
          out = if length
                  @head.read(length) || @stream.read(length)
                else
                  @head.read.to_s + @stream.read.to_s
                end
          return out unless buffer

          buffer.replace(out || "")
          out && buffer
        end

        def gets
          line = @head.gets
          return @stream.gets if line.nil?

          line.end_with?("\n") ? line : line + @stream.gets.to_s
        end

        def each
          while (line = gets)
            yield line
          end
        end

        def close
          @stream.close if @stream.respond_to?(:close)
        end
      end

      # Keeps the request in place while the app streams its answer.
      class Body
        def initialize(body, rq)
          @body = body
          @rq = rq
        end

        def each(&block)
          Current.with(@rq) { @body.each(&block) }
        end

        def close
          @body.close if @body.respond_to?(:close)
        end
      end
    end
  end
end
