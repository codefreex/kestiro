# frozen_string_literal: true

# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

require "digest"
require "fileutils"
require "json"
require "net/http"
require "openssl"
require "securerandom"
require "time"
require "uri"
require_relative "config"

module Kestiro
  module Protect
    VERSION = "0.1.0"

    # Only Kestiro can sign rule updates.
    RELEASE_KEY = "gazl74dkDGJOyKHAA7qAl87BcCk/51W+M9h5x+ow3F4="

    # Raised by a dangerous call that must not happen. The answer is 403.
    class Blocked < StandardError
      attr_reader :event

      def initialize(event)
        super("This request was blocked. Reference: #{event['id']}")
        @event = event
      end
    end

    # The request that is being handled. Threads and fibers that the app
    # starts for it know it too.
    module Current
      module_function

      if Fiber.respond_to?(:[]=)
        def get
          Fiber[:kestiro_request]
        end

        def set(rq)
          Fiber[:kestiro_request] = rq
        end
      else
        def get
          Thread.current[:kestiro_request]
        end

        def set(rq)
          Thread.current[:kestiro_request] = rq
        end
      end

      def with(rq)
        before = get
        set(rq)
        yield
      ensure
        set(before)
      end
    end

    # What the library remembers while a request is handled.
    class Request
      attr_reader :method, :path, :host, :client_ip, :user_agent, :agent_id, :session_id, :id, :headers, :inputs, :seen, :credential
      attr_accessor :user, :stop

      # Header names are in lower case.
      def initialize(method, raw_path, query, headers, client_ip, body = "")
        @headers = headers
        @method = method
        @path = Rules.unquote(Rules.text(raw_path))
        @host = headers["host"].to_s
        @client_ip = client_ip.to_s
        @user_agent = headers["user-agent"].to_s[0, 300]
        @agent_id = headers["x-kestiro-agent-id"].to_s
        @session_id = headers["x-kestiro-session-id"].to_s
        @id = headers["x-request-id"].to_s
        @seen = {}
        @inputs = []
        add("path", "", raw_path)
        form("query", query) unless query.to_s.empty?
        cookies = headers["cookie"].to_s.split(";").filter_map do |part|
          k, found, v = part.partition("=")
          [k.strip, v.strip.delete_prefix('"').delete_suffix('"')] unless found.empty?
        end
        cookies.each { |k, v| add("cookie", k, v) }
        headers.each { |k, v| add("header", k, v) unless %w[cookie authorization proxy-authorization].include?(k) }
        @credential = credential_of(cookies)
        read_body(headers["content-type"].to_s, body)
      end

      def add(where, name, value)
        @inputs << Rules::Input.new(where, Rules.text(name), Rules.text(value)) if value && !value.empty? && @inputs.length < 2000
      end

      private

      def fingerprint(s)
        Digest::SHA256.hexdigest(s)[0, 12]
      end

      # Says which credential a request used, never the credential.
      def credential_of(cookies)
        a = @headers["authorization"].to_s
        unless a.empty?
          kind, _, v = a.partition(" ")
          kind = Rules.lower(kind)
          v = v.strip
          if kind == "bearer"
            c = { "kind" => kind, "fingerprint" => fingerprint(v) }
            c["subject"] = subject_of(v) if v.count(".") == 2
            return c.compact
          end
          return { "kind" => kind, "subject" => Rules.text(v.unpack1("m").partition(":")[0])[0, 100] } if kind == "basic"

          return { "kind" => kind[0, 20], "fingerprint" => fingerprint(a) }
        end
        %w[x-api-key api-key x-auth-token].each do |h|
          return { "kind" => "api_key", "fingerprint" => fingerprint(@headers[h]) } unless @headers[h].to_s.empty?
        end
        name = cookies.find do |k, _|
          n = Rules.lower(k)
          n.include?("sess") || n.include?("auth") || n.include?("token") || n == "sid" || n.end_with?(".sid")
        end
        name && { "kind" => "session", "fingerprint" => fingerprint(name[1]) }
      end

      def subject_of(token)
        s = JSON.parse(token.split(".")[1].tr("-_", "+/").unpack1("m"))["sub"]
        s.is_a?(String) ? s[0, 100] : nil
      rescue JSON::ParserError, TypeError, NoMethodError
        nil # not a readable token: the fingerprint is enough
      end

      def form(where, s)
        s.split("&").first(2000).each do |part|
          k, _, v = part.partition("=")
          k = Rules.unquote(Rules.text(k.tr("+", " ")))
          add("query_name", k, k)
          add(where, k, Rules.unquote(Rules.text(v.tr("+", " "))))
        end
      end

      def walk(v, name, depth)
        return if depth > 32

        case v
        when String then add("json", name, v)
        when Array then v.each { |x| walk(x, name, depth + 1) }
        when Hash
          v.each do |k, x|
            add("query_name", k, k)
            walk(x, name.empty? ? k : "#{name}.#{k}", depth + 1)
          end
        end
      end

      def json(s)
        walk(JSON.parse(s, max_nesting: 200), "", 0)
        true
      rescue JSON::ParserError, EncodingError
        false
      end

      def read_body(content_type, body)
        return if body.empty?

        ct = Rules.lower(content_type.partition(";")[0].strip)
        if ct == "application/x-www-form-urlencoded"
          form("form", body)
        elsif ct == "application/json" || ct.end_with?("+json")
          json(Rules.text(body)) || add("body", "", body)
        elsif ct.start_with?("multipart/")
          m = /boundary="?([^";]+)"?/i.match(content_type)
          multipart(body.b, m[1].b) if m
        elsif !body.b.include?("\0")
          s = Rules.text(body)
          add("body", "", s) unless s.match?(/\A\s*[{\[]/) && json(s)
        end
      end

      def multipart(body, boundary)
        body.split("--".b + boundary, 202)[1..200].to_a.each do |part|
          head, found, data = part.partition("\r\n\r\n")
          next if found.empty?

          head = Rules.text(head)
          name = head[/[;\s]name="([^"]*)"/i, 1].to_s
          file = head[/filename="((?:[^"\\]|\\.)*)"/i, 1] || head[/filename\*=(?:utf-8'')?([^;\r\n]+)/i, 1]
          if file
            add("multipart_filename", name, file)
          else
            add("multipart", name, data[0, 65_536].delete_suffix("\r\n"))
          end
        end
      end
    end

    # The connection to Kestiro, the checks and the events.
    class Protector
      HIDDEN = %w[pass secret token key auth card cvv ssn pin].freeze

      attr_reader :config, :rules, :off, :requests, :calls, :blocked, :micros, :dropped
      attr_accessor :last_ok, :on_event

      def initialize(url: nil, token: nil, mode: nil, cache_file: nil, rule_keys: nil, log: nil, on_event: nil)
        @url = (url || ENV["KESTIRO_APP_URL"].to_s).sub(%r{/+\z}, "")
        @cache_file = cache_file || ENV["KESTIRO_APP_CACHE"].to_s
        @log = log
        @on_event = on_event
        @keys = (rule_keys || [RELEASE_KEY.unpack1("m0")]).map { |k| k.bytesize == 32 ? k : k.unpack1("m0") }
        @off = ENV["KESTIRO_APP_PROTECT"].to_s.casecmp?("off")
        @rules = Rules.new(JSON.parse(File.read(File.join(__dir__, "rules.json"), encoding: "UTF-8")))
        @config = Config.new("format" => Config::FORMAT, "mode" => mode || ENV["KESTIRO_APP_MODE"] || "monitor")
        @queue = []
        @lock = Mutex.new
        @wake = ConditionVariable.new
        @requests = @calls = @blocked = @dropped = 0
        @micros = 0.0
        @last_ok = now
        @last_stats = 0.0
        @pid = 0
        @kept = {}
        token ||= ENV["KESTIRO_APP_TOKEN"].to_s
        return if @off || token.empty?

        @token = Signed.token(token)
        raise ArgumentError, "set KESTIRO_APP_URL to the address Kestiro listens on" if @url.empty?

        load_cache
        start
      end

      def now
        Process.clock_gettime(Process::CLOCK_MONOTONIC)
      end

      def log(message)
        @log&.call("kestiro: #{message}")
      end

      # -------------------------------------------------------- connection

      # Starts the background work of this process. A web server that forks
      # workers gets it in every worker.
      def start
        return if @token.nil? || @pid == Process.pid

        @lock.synchronize do
          return if @pid == Process.pid

          @pid = Process.pid
          @closing = false
          @last_ok = now
          @threads = [method(:follow), method(:send_loop)].map do |run|
            Thread.new do
              Current.set(nil)
              Thread.current.name = "kestiro"
              Thread.current.report_on_exception = false
              run.call
            end
          end
        end
      end

      # Sends what is left and stops the background work.
      def close
        @closing = true
        @threads&.each(&:kill)
        flush(last: true) if @token
      end

      # Whether blocking falls back to monitoring because Kestiro has been away
      # longer than the customer allows.
      def lost?
        !@token.nil? && @config.on_loss == "monitor" && now - @last_ok > @config.loss_after
      end

      # ------------------------------------------------------------ checks

      # Records hits and returns the event of the first one that blocks.
      def decide(rq, call, hits)
        stop = nil
        config = @config
        hits.each do |h|
          mode = if !h.temp_rule.empty?
                   if config.off then "off"
                   else h.monitor_only ? "monitor" : "block"
                   end
                 else
                   config.mode_for(rq.method, rq.path, call, h.rule, h.category)
                 end
          next if mode == "off"

          block = mode == "block" && !h.monitor_only && !lost?
          # One request often opens the same file or sends the same statement
          # twice. That is one event.
          same = [h.rule, h.where, h.name, h.sample]
          e = rq.seen[same]
          e ||= rq.seen[same] = record(rq, call, h, mode, block)
          stop ||= e if block
        end
        rq.stop = stop if stop
        stop
      end

      # Checks the request itself. Returns the event that blocks it.
      def scan(rq)
        start
        from = now
        decide(rq, "", @config.match_temp(@rules, rq.method, rq.path, rq.inputs) + @rules.scan_request(rq.inputs))
      rescue StandardError => e # a fault in this library must never break the app
        log("a check failed: #{e.class}: #{e.message}")
        nil
      ensure
        @requests += 1
        @micros += (now - from) * 1e6 if from
      end

      # Looks at one dangerous call made while a request is handled. It raises
      # Blocked when the call must not happen. A call that belongs to no
      # request is not checked.
      def check(kind, text = "", **call)
        rq = Current.get
        return if rq.nil? || @off || @config.off || Thread.current[:kestiro_busy]

        from = now
        stop = nil
        begin
          Thread.current[:kestiro_busy] = true
          h = @rules.check_call(rq.inputs, kind, text, allow_hosts: @config.allow_hosts, **call)
          stop = decide(rq, kind, [h]) if h
        rescue StandardError => e # a fault in this library must never break the app
          log("a check failed: #{e.class}: #{e.message}")
        ensure
          Thread.current[:kestiro_busy] = false
          @calls += 1
          @micros += (now - from) * 1e6
        end
        raise Blocked, stop if stop
      end

      # Remembers where a server that the request chose sends us.
      def redirected(host, location)
        rq = Current.get
        return if rq.nil? || location.to_s.empty?

        h = Rules.lower(host.to_s).b
        rq.add("redirect", "location", location) if rq.inputs.any? { |x| Rules.host_from?(Rules.lower(x.value).b, h) }
      end

      # The answer to a request that must not reach the app, or nil.
      def refuse(rq)
        if !rq.agent_id.empty? && (@config.stopped || @config.stopped_agents.include?(rq.agent_id))
          return ["text/plain; charset=utf-8", "Stop agents is on. This agent's request was not run."]
        end

        stop = scan(rq)
        stop && blocked_answer(rq, stop)
      end

      def blocked_answer(rq, event)
        if rq.headers["accept"].to_s.include?("text/html")
          return ["text/html; charset=utf-8", "<!doctype html><title>Request blocked</title><h1>Request blocked</h1><p>This request looked like an attack, " \
                                              "so it was stopped. Reference: #{event['id']}</p>"]
        end

        ["application/json", JSON.generate("error" => "This request was blocked.", "reference" => event["id"])]
      end

      private

      def record(rq, call, h, mode, block)
        n = Rules.lower(h.name)
        e = {
          "id" => "evt_#{SecureRandom.hex(9)}", "at" => Time.now.utc.iso8601(6), "rule" => h.rule, "category" => h.category,
          "severity" => h.severity, "title" => h.title, "action" => block ? "blocked" : "logged", "mode" => mode, "call" => call,
          "method" => rq.method, "host" => rq.host, "path" => rq.path, "where" => h.where, "param" => h.name,
          "sample" => HIDDEN.any? { |s| n.include?(s) } ? "[hidden]" : h.sample, "client_ip" => rq.client_ip, "user_agent" => rq.user_agent,
          "agent_id" => rq.agent_id, "session_id" => rq.session_id, "user" => rq.user.to_s, "credential" => rq.credential,
          "request_id" => rq.id, "temp_rule" => h.temp_rule
        }
        @blocked += 1 if block
        @on_event&.call(e)
        return e unless @token

        @lock.synchronize do
          if @queue.length < 1000 then @queue << e
          else @dropped += 1
          end
          @wake.signal if block
        end
        e
      end

      def load_cache
        return if @cache_file.empty? || !File.file?(@cache_file)

        kept = JSON.parse(File.read(@cache_file, encoding: "UTF-8"))
        apply(kept)
        @kept = kept
      rescue StandardError => e
        log("the saved settings were not used: #{e.message}")
      end

      def save_cache
        return if @cache_file.empty?

        FileUtils.mkdir_p(File.dirname(@cache_file), mode: 0o700)
        fresh = "#{@cache_file}.#{Process.pid}"
        File.open(fresh, File::WRONLY | File::CREAT | File::TRUNC, 0o600) { |f| f.write(JSON.generate(@kept)) }
        File.rename(fresh, @cache_file)
      rescue SystemCallError => e
        log("the settings could not be saved: #{e.message}")
      end

      # Checks and takes over new settings and rules. An older version is never
      # accepted.
      def apply(a)
        rules = a["rules"] && Signed.rules(a["rules"], @keys)
        config = a["config"] && Signed.config(a["config"], @token[2])
        raise ArgumentError, "the settings are for another app" if config && !config.app.empty? && config.app != @token[0]

        @rules = rules if rules && rules.version > @rules.version
        @config = config if config && config.version >= @config.version
      end

      def call(request, timeout)
        u = URI(@url)
        request["Authorization"] = "Bearer #{@token[0]}.#{@token[1]}"
        request["Kestiro-Library"] = "ruby/#{VERSION}"
        Net::HTTP.start(u.hostname, u.port, nil, use_ssl: u.scheme == "https", open_timeout: 5, read_timeout: timeout, max_retries: 0) { |c| c.request(request) }
      end

      # Keeps one waiting request open to Kestiro, so a new mode or Stop agents
      # arrives at once.
      def follow
        wait = 1
        first = true
        base = URI(@url).path
        until @closing
          begin
            q = first ? "after=0&wait=0" : "after=#{@config.version}&wait=25"
            r = call(Net::HTTP::Get.new("#{base}/v1/app/config?#{q}&rules_after=#{@rules.version}"), 40)
            if r.code == "200"
              a = JSON.parse(r.body)
              apply(a)
              @kept.merge!(a.compact)
              save_cache
            elsif r.code != "204"
              raise ArgumentError, "answer #{r.code}"
            end
            first = false
            wait = 1
            @last_ok = now
          rescue StandardError => e # never stop following
            log("could not read the settings: #{e.message}")
            sleep(wait)
            wait = [2 * wait, 15].min
          end
        end
      end

      def send_loop
        until @closing
          @lock.synchronize { @wake.wait(@lock, 0.5) }
          flush
        end
      end

      # Posts events in small batches. Events wait in memory while Kestiro is
      # away; when the queue is full, new ones are counted and dropped.
      def flush(last: false)
        stats = last || now - @last_stats > 15
        events = @lock.synchronize { @queue.first(200) }
        return if events.empty? && !stats

        post = Net::HTTP::Post.new("#{URI(@url).path}/v1/app/events", "Content-Type" => "application/json")
        post.body = JSON.generate("library" => "ruby/#{VERSION}", "pid" => Process.pid, "program" => File.basename($PROGRAM_NAME.to_s), "dropped" => @dropped,
                                  "requests" => @requests, "calls" => @calls, "blocked" => @blocked, "micros" => @micros.to_i, "events" => events)
        return if call(post, 5).code.to_i >= 500

        @lock.synchronize { @queue.shift(events.length) }
        @last_stats = now
      rescue StandardError => e # Kestiro is away: try again on the next turn
        log("events wait: #{e.message}")
      end
    end
  end
end
