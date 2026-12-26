# frozen_string_literal: true

# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

require "json"
require "time"
require_relative "ed25519"
require_relative "rules"

module Kestiro
  module Protect
    # The signed set of choices a customer made in Kestiro.
    class Config
      FORMAT = "kestiro-app-config/1"

      attr_reader :version, :app, :calls, :allow_hosts, :max_body, :on_loss, :loss_after, :stopped, :stopped_agents, :off

      def self.covers?(route, path)
        r = route.delete_suffix("/")
        r.empty? || route == path || path == r || path.start_with?("#{r}/")
      end

      def initialize(d)
        raise ArgumentError, "read settings: unknown format" if d["format"] != FORMAT

        @version = d["version"] || 0
        @app = d["app"] || ""
        @mode = %w[block off].include?(d["mode"]) ? d["mode"] : "monitor"
        @calls = d["calls"] || {}
        @routes = d["routes"] || []
        @rules = d["rules"] || {}
        @allow_hosts = d["allow_hosts"] || []
        @max_body = d["max_body"].to_i.positive? ? d["max_body"] : 1 << 20
        @on_loss = d["on_loss"].to_s.empty? ? "keep" : d["on_loss"]
        @loss_after = d["loss_after"].to_i.positive? ? d["loss_after"] : 60
        @stopped = d["stopped"] ? true : false
        @stopped_agents = d["stopped_agents"] || []
        @off = d["off"] ? true : false
        @temp = (d["temp_rules"] || []).map do |t|
          allow = t["allow_pattern"].to_s.empty? ? nil : Regexp.new("\\A(?:#{Rules.regexp(t['allow_pattern']).source})\\z")
          [t, allow, t["expires_at"].to_s.empty? ? nil : Time.parse(t["expires_at"])]
        end
      end

      # The mode for a rule on a route. call is empty for a check of the
      # request itself. The most specific choice wins: this kind of call on
      # this route, the route, this kind of call, the rule, its category, then
      # the default. Turning a kind of call off applies everywhere except where
      # a route says otherwise for that same kind.
      def mode_for(method, path, call, rule, category)
        return "off" if @off

        mode = for_call = nil
        best_mode = best_call = -1
        @routes.each do |r|
          next if (r["method"] && !r["method"].empty? && !r["method"].casecmp?(method)) || !Config.covers?(r["path"], path)

          size = r["path"].length
          if r["mode"] && !r["mode"].empty? && size > best_mode
            mode = r["mode"]
            best_mode = size
          end
          m = call.empty? ? nil : (r["calls"] || {})[call]
          if m && size > best_call
            for_call = m
            best_call = size
          end
        end
        return for_call if for_call

        m = call.empty? ? nil : @calls[call]
        return "off" if m == "off"

        mode || m || @rules[rule] || @rules[category] || @mode
      end

      # The temporary block rules the request breaks.
      def match_temp(rules, method, path, inputs)
        out = []
        @temp.each do |t, allow, expires|
          next if t["mode"] == "off" || (expires && Time.now >= expires) || (!t["method"].to_s.empty? && !t["method"].casecmp?(method))

          if t["path_match"] == "exact"
            next unless [t["path"], t["path"].sub(%r{/+\z}, "")].include?(path)
          elsif !Config.covers?(t["path"], path)
            next
          end
          hit = lambda do |where = "path", name = "", sample = ""|
            Rules::Hit.new("temporary:#{t['id']}", "temporary_rule", "high", t["title"], where, name, sample[0, 200], "", t["mode"] != "block", t["id"])
          end
          attack = t["attack"]
          if attack == "all"
            out << hit.call
          elsif t["param"].to_s.empty?
            m = rules.scan_request(inputs).find { |h| h.category == attack }
            out << hit.call(m.where, m.name, m.sample) if m
          else
            x = inputs.find { |i| breaks?(rules, attack, allow, t["param"], i) }
            out << hit.call(x.where, x.name, x.value) if x
          end
        end
        out
      end

      private

      def breaks?(rules, attack, allow, param, x)
        return false if %w[header path query_name body].include?(x.where)

        n = Rules.lower(x.name)
        p = Rules.lower(param)
        return false unless n == p || n.end_with?(".#{p}")
        return true if allow && !allow.match?(x.value)

        v = rules.normalize(x.value)
        if rules.strict[attack]
          form, pattern = rules.strict[attack]
          pattern.match?(v[form]) || (attack == "path_traversal" && v.had_nul)
        else
          attack == "server_side_request_forgery" && !rules.address_in(x.name, v.decoded)[0].empty?
        end
      end
    end

    # Signed settings and signed rules.
    module Signed
      module_function

      # Checks the signature and returns the signed file. The purpose is part
      # of what is signed, so rules can never be passed off as settings.
      def open(envelope, purpose, key)
        b = envelope["payload"].unpack1("m0")
        unless Ed25519.verify(key, "#{purpose}\n".b + b, envelope["sig"].unpack1("m0"))
          raise ArgumentError, "read signed file: the signature does not match"
        end

        JSON.parse(b)
      end

      def config(envelope, key)
        Config.new(open(envelope, Config::FORMAT, key))
      end

      def rules(envelope, keys)
        error = ArgumentError.new("read signed file: no key")
        keys.each do |k|
          return Rules.new(open(envelope, Rules::FORMAT, k))
        rescue ArgumentError => e
          error = e
        end
        raise error
      end

      # Reads kapp1.<id>.<secret>.<public key>.
      def token(s)
        p = s.strip.split(".", -1)
        if p.length != 4 || p[0] != "kapp1" || p[1].empty? || p[2].empty? || !p[3].match?(/\A[0-9a-fA-F]{64}\z/)
          raise ArgumentError, "the Kestiro app token is not complete"
        end

        [p[1], p[2], [p[3]].pack("H*")]
      end
    end
  end
end
