# frozen_string_literal: true

# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

require "ipaddr"
require "set"
require "socket"

module Kestiro
  module Protect
    # The checks every Kestiro library shares. The rules come from
    # sdks/spec/rules.json, and the shared cases in sdks/spec prove that every
    # language gives the same answers.
    #
    # Request values are read as UTF-8. Dangerous calls are read as bytes: all
    # that matters in them is ASCII, and Ruby finds a byte faster.
    class Rules
      FORMAT = "kestiro-app-rules/1"

      Input = Struct.new(:where, :name, :value)

      Hit = Struct.new(:rule, :category, :severity, :title, :where, :name, :sample, :call, :monitor_only, :temp_rule)

      # One value in the forms the rules read.
      Norm = Struct.new(:decoded, :lower, :sql, :compact, :path, :had_nul, :address)

      Check = Struct.new(:id, :category, :severity, :title, :where, :headers, :check, :form, :patterns, :needs, :also, :monitor_only)

      PLAIN = /\A[A-Za-z0-9_-]*\z/
      PERCENT = /%(?:[uU]([0-9a-fA-F]{4})|([0-9a-fA-F]{2}))/n
      # Old path decoders accepted these long forms of . / and \.
      LONG = { "\xC0\xAE" => ".", "\xE0\x80\xAE" => ".", "\xC0\xAF" => "/", "\xE0\x80\xAF" => "/", "\xC1\x9C" => "\\" }.to_h { |k, v| [k.b, v.b] }
      LONG_RE = Regexp.union(LONG.keys)
      WIDE = { "\uff0e" => ".", "\uff0f" => "/", "\uff3c" => "\\", "\u2215" => "/", "\u2216" => "\\" }.freeze
      WIDE_RE = /[\uff0e\uff0f\uff3c\u2215\u2216]/
      SPACE = " \t-\r\u00a0"
      # For String#delete and #tr_s, which are much faster than a pattern.
      COMPACT = "\u0000- \u007f\u00a0"
      ENTITY = /&(?:#([0-9]{1,7});?|#[xX]([0-9a-fA-F]{1,6});?|([A-Za-z]{2,8});)/
      METADATA_HOSTS = Set["metadata", "metadata.google.internal", "metadata.goog", "instance-data", "instance-data.ec2.internal"]
      METADATA = %w[169.254.169.254 169.254.170.2 169.254.170.23 100.100.100.200 fd00:ec2::254 fd00:ec2::23].to_h { |a| [IPAddr.new(a).to_s, true] }
      INTERNAL = %w[10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 198.18.0.0/15 127.0.0.0/8 169.254.0.0/16 0.0.0.0/8
                    192.0.0.0/24 224.0.0.0/3 ::1/128 ::/128 fc00::/7 fe80::/10 ff00::/8].map { |n| IPAddr.new(n) }.freeze
      LOOSE = /\A(?:0x[0-9a-f]+|0[0-7]+|0|[1-9][0-9]*)\z/
      SCHEME = /\A([a-z][a-z0-9+.\-]{1,15}):/
      HOSTISH = %r{\A(?:\[[0-9a-f:.]+\]|[a-z0-9.\-]+)(?::[0-9]{1,5})?(?:[/?#]|\z)}
      IPV4ISH = /\A[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?::[0-9]+)?\z/
      FILE_EXT = /\.[a-z0-9]{1,5}\z/
      DOMAINISH = /\A[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::[0-9]+)?\z/
      DIGITS = /\A[+-]?[0-9]+\z/
      NUMBER = /\A[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:e[+-]?[0-9]+)?\z/
      WORD_END = /[ \t;|&`\n\r)$<>]/
      BASE64 = %r{\A[A-Za-z0-9+/_-]{8,}={0,2}\z}
      CONTROL = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/n
      WORD_CHAR = /[a-zA-Z0-9_$@\x80-\xff]+/n
      NUM_CHAR = /[a-zA-Z0-9_$@.\x80-\xff]+/n
      DOLLAR = /\$[A-Za-z_]{0,30}\$/
      STATEMENT = Set.new(%w[union select insert update delete drop alter create truncate exec execute or and xor into])
      SAFE_SHELL = %r{\A[A-Za-z0-9_@%+=:,./]+\z}
      ASSIGNMENT = /\A[A-Za-z_][A-Za-z0-9_]*=/
      NESTED_CMD = %r{(?:\A|[\s"\\/])cmd(?:\.exe)?"?\s+(?:/[a-z:]+\s+)*/[ck]\s+"}i
      NESTED = %r{(?:\A|[\s;|&/])(?:ba|da|z|k|a)?sh\s+-[a-z]*c\s+(['"])}
      HOST_CHARS = /[a-z0-9\-._]/
      EMPTY = Input.new("", "", "")

      class << self
        # Lower case for A to Z only, so every language agrees.
        def lower(s)
          s.tr("A-Z", "a-z")
        end

        # Any text as valid UTF-8.
        def text(s)
          s = s.to_s
          case s.encoding
          when Encoding::UTF_8 then nil
          when Encoding::BINARY, Encoding::US_ASCII then s = s.dup.force_encoding("UTF-8")
          else s = s.encode("UTF-8", invalid: :replace, undef: :replace)
          end
          s.valid_encoding? ? s : s.scrub("\ufffd")
        end

        def percent_decode(s)
          return s unless s.include?("%")

          b = s.b.gsub(PERCENT) do
            if Regexp.last_match(1)
              v = Regexp.last_match(1).hex
              v.between?(0xD800, 0xDFFF) ? "?".b : [v].pack("U").b
            else
              Regexp.last_match(2).hex.chr.b
            end
          end
          text(b.gsub(LONG_RE, LONG))
        end

        # Ruby's ^ and $ work on lines, and its classes can be nested. The
        # shared rules mean neither.
        def regexp(pattern)
          out = +""
          inside = false
          pattern.scan(/\\.|\[\^?|./m) do |c|
            if inside
              inside = false if c == "]"
              c = c.gsub(/[\[&]/) { "\\#{_1}" } unless c.start_with?("\\")
            elsif c.start_with?("[")
              inside = true
            elsif c == "^"
              c = "\\A"
            elsif c == "$"
              c = "\\Z"
            end
            out << c
          end
          Regexp.new("(?a:#{out})")
        end

        def collapse(s)
          s = s.tr_s(SPACE, " ")
          s = s[1..] if s.start_with?(" ")
          s.end_with?(" ") ? s[0..-2] : s
        end

        def strip_sql_comments(s)
          out = +""
          loop do
            head, found, rest = s.partition("/*")
            out << head
            return out if found.empty?

            out << " "
            body, _, s = rest.partition("*/")
            # MySQL runs /*!50000 select */.
            out << body[1..].sub(/\A[0-9]+/, "") << " " if body.start_with?("!")
          end
        end

        def strict_ip(h)
          return nil if h.count(".") == 3 && !h.include?(":") && h.split(".").any? { |p| p.length > 1 && p.start_with?("0") }

          h = h.partition("%")[0]
          return nil unless h.match?(/\A(?:[0-9]+(?:\.[0-9]+){3}|[0-9a-fA-F:.]*:[0-9a-fA-F:.]*)\z/)

          a = IPAddr.new(h.to_s.dup.force_encoding("US-ASCII"))
          a.ipv6? && a.ipv4_mapped? ? a.native : a
        rescue IPAddr::Error
          nil
        end

        # Reads the forms inet_aton accepts: 2130706433, 0x7f000001, 127.1.
        def loose_ipv4(h)
          parts = h.split(".", -1)
          return nil if parts.empty? || parts.length > 4

          out = 0
          parts.each_with_index do |p, i|
            return nil unless LOOSE.match?(p)

            v = if p.start_with?("0x") then p[2..].hex
                elsif p.length > 1 && p.start_with?("0") then p.oct
                else p.to_i
                end
            last = i == parts.length - 1
            return nil if v > (last ? (1 << (32 - 8 * i)) - 1 : 255)

            out |= last ? v : v << (24 - 8 * i)
          end
          IPAddr.new(out, Socket::AF_INET)
        end

        def parse_ip(h)
          strict_ip(h) || loose_ipv4(h)
        end

        def address_class(a)
          return "metadata" if METADATA.key?(a.to_s)

          if a.ipv6?
            b = a.hton
            v4 = if b[0, 4] == "\x00\x64\xff\x9b".b then b[12, 4]
                 elsif b[0, 2] == "\x20\x02".b then b[2, 4]
                 end
            if v4
              c = address_class(IPAddr.new_ntoh(v4))
              return c unless c.empty?
            end
          end
          INTERNAL.any? { |n| n.family == a.family && n.include?(a) } ? "internal" : ""
        end

        # The host of an address that names its scheme.
        def host_of(address)
          s = address.include?(":") ? address.partition(":")[2] : address
          s = s.tr("\\", "/").sub(%r{\A/+}, "").split(%r{[/?#]}, 2)[0] || ""
          s = s.rpartition("@")[2]
          return lower(s[1...s.index("]")]) if s.start_with?("[") && (s.index("]") || 0).positive?

          s = lower(unquote(s.partition(":")[0]))
          s.end_with?(".") ? s[0..-2] : s
        end

        def unquote(s)
          s.include?("%") ? text(s.b.gsub(/%([0-9a-fA-F]{2})/n) { Regexp.last_match(1).hex.chr.b }) : s
        end

        def host_port(u)
          u = u.partition("://")[2] if u.include?("://")
          (u.split(%r{[/?#\\]}, 2)[0] || "").rpartition("@")[2]
        end

        def command_word(w)
          w = w.gsub(/\A["']+|["']+\z/, "")
          w = w[([w.rindex("/") || -1, w.rindex("\\") || -1].max + 1)..]
          w.end_with?(".exe") ? w[0...-4] : w
        end

        def split_word(s)
          s = s.sub(/\A[ \t]+/, "")
          i = s.index(WORD_END)
          i ? [s[0...i], s[i..]] : [s, ""]
        end

        # The forms in which an app may use a request value.
        def variants(v)
          out = [v.b]
          add = lambda do |s|
            s = s.b
            out << s if s.length >= 2 && !out.include?(s)
          end
          add.call(v.strip)
          add.call(percent_decode(v)) if v.include?("%")
          add.call(percent_decode(v.tr("+", " "))) if v.include?("+")
          if BASE64.match?(v)
            t = v.sub(/=+\z/, "").tr("-_", "+/")
            begin
              s = (t + "=" * (-t.length % 4)).unpack1("m0")
              add.call(s) if s.dup.force_encoding("UTF-8").valid_encoding? && !CONTROL.match?(s)
            rescue ArgumentError
              nil # not base64
            end
          end
          out
        end

        # [start, end, kind] of each token. An end past the text: not closed.
        def sql_tokens(s, dialect)
          out = []
          mysql = dialect == "mysql"
          n = s.length
          i = 0
          quoted = lambda do |at, q, escape|
            j = at + 1
            while j < n
              c = s.getbyte(j)
              if escape && c == 92
                j += 2
              elsif c == q
                return j + 1 if s.getbyte(j + 1) != q

                j += 2
              else
                j += 1
              end
            end
            n + 1
          end
          till = lambda do |mark, start, extra, missing|
            j = s.index(mark, start)
            j ? j + extra : missing
          end
          while i < n
            c = s.getbyte(i)
            if c == 32 || c.between?(9, 13)
              i += 1
              next
            end
            start = i
            kind = "p"
            two = s[i, 2]
            if c == 39
              last = out[-1]
              esc = mysql || (last && last[2] == "w" && last[1] == i && last[1] - last[0] == 1 && "eE".include?(s[i - 1]))
              kind = "s"
              i = quoted.call(i, 39, esc)
            elsif c == 34
              kind = mysql ? "s" : "q"
              i = quoted.call(i, 34, mysql)
            elsif c == 96
              kind = "q"
              i = quoted.call(i, 96, false)
            elsif c == 91 && dialect == "mssql"
              kind = "q"
              i = till.call("]", i, 1, n + 1)
            elsif two == "--" || (c == 35 && mysql)
              kind = "c"
              i = till.call("\n", i, 0, n)
            elsif two == "/*"
              kind = "c"
              i = till.call("*/", i + 2, 2, n)
            elsif c == 36 && dialect == "postgres" && s.index(DOLLAR, i) == i
              tag = s[DOLLAR.match(s, i).begin(0)...DOLLAR.match(s, i).end(0)]
              kind = "s"
              i = till.call(tag, i + tag.length, tag.length, n + 1)
            elsif c.between?(48, 57)
              kind = "n"
              i = NUM_CHAR.match(s, i).end(0)
            elsif c >= 128 || c == 95 || c == 36 || c == 64 || c.between?(65, 90) || c.between?(97, 122)
              kind = "w"
              i = WORD_CHAR.match(s, i).end(0)
            else
              i += 1
            end
            out << [start, i, kind]
          end
          out
        end

        # What remains of a path, and whether .. left the starting folder.
        def climb(p)
          stack = []
          out = false
          p.split("/").each do |s|
            next if s.empty? || s == "."

            if s != ".." then stack << s
            elsif stack.empty? then out = true
            else stack.pop
            end
          end
          [stack.join("/"), out]
        end

        # "a=1&b=2" ends in an assignment, which runs nothing.
        def starts_command?(s)
          s = s.sub(/\A[ \t\r\n;|&]+/, "")
          return false if s.empty?

          i = s.index(/[ \t\r\n;|&]/)
          w = i ? s[0...i] : s
          rest = i ? s[i..].sub(/\A[ \t]+/, "") : ""
          return true unless ASSIGNMENT.match?(w)

          (!rest.empty? && !"\r\n;|&".include?(rest[0])) || w.include?("`") || w.include?("(")
        end

        # Whether the value chose the host: as a whole name, or an address
        # that means the same one.
        def host_from?(v, host)
          return false if host.empty?

          a = v.index(host)
          while a
            b = a + host.length
            return true if (a.zero? || !HOST_CHARS.match?(v[a - 1])) && (b == v.length || !HOST_CHARS.match?(v[b]))

            a = v.index(host, a + 1)
          end
          want = parse_ip(host.delete("[]"))
          return false if want.nil?

          i = v.index("//")
          parse_ip(host_of(i ? v[i..] : "http://#{v}").delete("[]")) == want
        end
      end

      attr_reader :version, :strict

      def initialize(doc)
        raise ArgumentError, "read rules: unknown format" if doc["format"] != FORMAT

        limits = doc["limits"] || {}
        if [doc["request"], doc["calls"]].any? { |l| l.nil? || l.empty? } || !limits["value"] || !limits["total"]
          raise ArgumentError, "read rules: the file is not complete"
        end

        @version = doc["version"]
        @max_value = limits["value"]
        @max_total = limits["total"]
        @max_inputs = limits["inputs"]
        @entities = doc["entities"]
        @request = doc["request"].map do |q|
          Check.new(q["id"], q["category"], q["severity"], q["title"], Set.new(q["in"] || []), Set.new(q["headers"] || []), q["check"],
                    (q["form"] || "lower").to_sym, (q["re"] || []).map { |p| Rules.regexp(p) }, q["needs"], q["also"] && Rules.regexp(q["also"]), q["monitor_only"] ? true : false)
        end
        @calls = doc["calls"].to_h { |c| [c["id"], c] }
        @lists = doc["lists"]
        @sets = @lists.transform_values { |v| Set.new(v) }
        @pat = doc["patterns"].transform_values { |p| Rules.regexp(p) }
        @strict = doc["strict"].transform_values { |s| [s["form"].to_sym, Rules.regexp(s["re"])] }
        @sensitive = @request.find { |q| q.id == "traversal.sensitive_file" }&.patterns&.first
        # Browsers send the same headers with every request. Header values that
        # matched nothing are remembered, so they are checked once.
        @clean = {}
      end

      # ------------------------------------------------------------ requests

      def normalize(value)
        s = value[0, @max_value]
        d = s
        3.times do
          after = Rules.percent_decode(d)
          after = after.gsub(WIDE_RE, WIDE) unless after.ascii_only?
          after = after.gsub(ENTITY) { unescape(Regexp.last_match) } if after.include?("&")
          break if after == d

          d = after
        end
        nul = d.include?("\0") || s.include?("%00")
        d = d.delete("\0") if nul
        low = Rules.lower(d)
        l = Rules.collapse(low)
        Norm.new(d, l, l.include?("/*") ? Rules.collapse(Rules.strip_sql_comments(l)) : l, low.delete(COMPACT), low.tr("\\", "/"), nul, nil)
      end

      def scan_request(inputs)
        hits = []
        total = 0
        inputs.first(@max_inputs).each do |x|
          break if total >= @max_total
          next if x.value.empty? || PLAIN.match?(x.value)

          total += [x.value.length, @max_value].min
          header = x.where == "header"
          key = header && x.value.length < 512 ? [x.name, x.value] : nil
          next if key && @clean.key?(key)

          before = hits.length
          n = nil
          @request.each do |q|
            next unless header ? q.headers.include?("*") || q.headers.include?(x.name) : q.where.include?(x.where)

            n ||= normalize(x.value)
            m = match(q, x, n)
            hits << Hit.new(q.id, q.category, q.severity, q.title, x.where, x.name, m[0, 200], "", q.monitor_only, "") if m
          end
          if key && hits.length == before
            @clean = {} if @clean.length >= 2000
            @clean[key] = true
          end
        end
        hits
      end

      # Looks for an internal address in a request value.
      def address_in(name, decoded)
        none = ["", ""]
        v = decoded.strip
        return none if v.empty? || v.length > 4096

        lv = Rules.lower(v.tr("\\", "/"))
        m = SCHEME.match(lv)
        if m && !@sets["dangerous_schemes"].include?(m[1]) && !@sets["web_schemes"].include?(m[1])
          return none unless /[0-9]/.match?(lv[m.end(0)] || "")

          m = nil # host:port, not a scheme
        end
        return ["scheme", v[0, 80]] if m && @sets["dangerous_schemes"].include?(m[1])

        if m then host = Rules.host_of(lv)
        elsif lv.start_with?("//") then host = Rules.host_of("http:#{lv}")
        elsif fetch_name?(name) && HOSTISH.match?(lv) && lv.match?(/[.:\[]/) then host = Rules.host_of("http://#{lv}")
        else return none
        end
        c = host_class(host)
        return [c, v[0, 80]] if c == "metadata" || (c == "internal" && !@sets["redirect_names"].include?(Rules.lower(name)))

        none
      end

      def host_class(host)
        h = Rules.lower(host.strip)
        h = h[0..-2] if h.end_with?(".")
        h = h[1..] if h.start_with?("[")
        h = h[0..-2] if h.end_with?("]")
        h = h.partition("%")[0]
        return "" if h.empty?
        return "metadata" if METADATA_HOSTS.include?(h)
        return "internal" if @lists["loopback_names"].any? { |n| h == n || h.end_with?(".#{n}") }

        @lists["wildcard_dns"].each do |d|
          next unless h.end_with?(".#{d}")

          p = h[0...-(d.length + 1)].split(/[.-]/).reject(&:empty?)
          h = p.last(4).join(".") if p.length >= 4
        end
        a = Rules.parse_ip(h)
        return Rules.address_class(a) if a

        h.end_with?(*@lists["internal_suffixes"]) ? "internal" : ""
      end

      # ----------------------------------------------------- dangerous calls

      # Reports whether a request value changed the meaning of a dangerous
      # call. Returns nil or a Hit.
      def check_call(inputs, kind, text = "", args: nil, dialect: "", platform: "", format: "", resolved: [], allow_hosts: [])
        text = text.to_s.b
        return hit("app.deserialize", kind, EMPTY, text) if kind == "deserialize" && bad_class?(format, text)

        case kind
        when "sql"
          low = Rules.lower(text)
          tokens = []
          check = ->(v) { sql(v, text, low, dialect, tokens) }
        when "shell"
          args = args&.map { |a| a.to_s.b }
          check = ->(v) { args && !args.empty? ? program(v, args) : shell(v, text, platform) }
        when "file" then check = ->(v) { file(v, text) }
        when "web" then check = ->(v) { web(v, text, resolved, allow_hosts) }
        when "deserialize" then check = ->(v) { data(v, text, format) }
        when "template" then check = ->(v) { text.include?(v) && @pat["template_code"].match?(v) ? ["app.template", false] : nil }
        else return nil
        end
        weak = nil
        inputs.first(@max_inputs).each do |x|
          s = x.value
          next if s.length < 2 || s.length > 1 << 20
          next if kind != "shell" && kind != "web" && PLAIN.match?(s) && !BASE64.match?(s)

          Rules.variants(s).each do |v|
            f = check.call(v)
            h = f && hit(f[0], kind, x, v, f[1])
            next unless h
            return h unless h.monitor_only

            weak ||= h
          end
        end
        weak
      end

      private

      def unescape(m)
        return @entities.fetch(Rules.lower(m[3]), m[0]) if m[3]

        v = m[1] ? m[1].to_i : m[2].hex
        v > 0x10FFFF || v.between?(0xD800, 0xDFFF) ? m[0] : [v].pack("U")
      end

      def match(q, x, n)
        text = n[q.form]
        # Most values hold none of the text a rule needs, so this short test
        # saves the pattern.
        return nil if q.needs && q.needs.none? { |s| text.include?(s) }
        return special(q.check, x, n) if q.check

        q.patterns.each do |p|
          m = text[p]
          return q.also.nil? || q.also.match?(text) ? m : nil if m && !m.empty?
        end
        nil
      end

      def special(check, x, n)
        case check
        when "sql_tautology" then tautology(n.sql)
        when "null_byte" then n.had_nul ? "%00" : nil
        when "command_chain" then chain(n.decoded)
        when "command_substitution" then substitution(n.decoded)
        when "scanner_agent" then @lists["scanner_agents"].find { |s| n.lower.include?(s) }
        when "address_metadata" then address(x, n, "metadata")
        when "address_scheme" then address(x, n, "scheme")
        when "address_internal" then address(x, n, "internal")
        end
      end

      def tautology(s)
        at = 0
        8.times do
          m = @pat["sql_comparison"].match(s, at)
          return nil unless m

          at = m.end(0)
          a, op, b = m.captures
          lit_a, lit_b = [a, b].map { |t| t.start_with?("'", '"') || NUMBER.match?(t) }
          left, right = [a, b].map { |t| t.length > 1 && t.start_with?("'", '"') ? t[1..-2] : t }
          case op
          when "=", "like" then return m[0] if left == right && lit_a == lit_b
          when "<>", "!=" then return m[0] if lit_a && lit_b && left != right
          else
            return m[0] if NUMBER.match?(left) && NUMBER.match?(right) && left.to_f.public_send(op, right.to_f)
          end
        end
        nil
      end

      def looks_argument?(cmd, arg)
        return false if arg.empty?
        return true if "-/~$\\%><`".include?(arg[0]) || arg.include?("/") || IPV4ISH.match?(arg)

        (@sets["number_commands"].include?(cmd) && DIGITS.match?(arg)) || (@sets["file_commands"].include?(cmd) && FILE_EXT.match?(arg)) ||
          (@sets["net_commands"].include?(cmd) && DOMAINISH.match?(arg))
      end

      def chain(decoded)
        s = Rules.lower(decoded).tr("\r\t", "\n ")
        i = -1
        while (i = s.index(/[;|&\n`]/, i + 1))
          rest = s[(i + 1)..].sub(/\A[|&;]+/, "").sub(/\A +/, "")
          rest = rest[5..].sub(/\A +/, "") if rest.start_with?("sudo ")
          w, after = Rules.split_word(rest)
          tok = Rules.command_word(w)
          next if tok.empty?

          if @sets["no_arg_commands"].include?(tok)
            a = after.sub(/\A +/, "")
            return s[i, 60] if a.empty? || ";|&#`\n)-".include?(a[0])
          end
          return s[i, 60] if @sets["arg_commands"].include?(tok) && looks_argument?(tok, Rules.split_word(after)[0])
        end
        nil
      end

      def substitution(decoded)
        s = Rules.lower(decoded)
        at = 0
        4.times do
          m = @pat["shell_substitution"].match(s, at)
          return nil unless m

          at = m.end(0)
          tok = m[1] || m[2]
          return m[0] unless tok

          t = Rules.command_word(tok)
          return m[0] if @sets["no_arg_commands"].include?(t) || @sets["arg_commands"].include?(t) || tok.start_with?("/")
        end
        nil
      end

      def address(x, n, kind)
        n.address ||= address_in(x.name, n.decoded)
        n.address[0] == kind ? n.address[1] : nil
      end

      def fetch_name?(name)
        n = Rules.lower(name)
        return true if n.end_with?("url", "uri")

        @lists["fetch_names"].any? { |f| n == f || n.end_with?("_#{f}", "-#{f}", ".#{f}") || n.start_with?("#{f}_") }
      end

      def hit(rule, call, x, sample, monitor = false)
        c = @calls[rule]
        c && Hit.new(c["id"], c["category"], c["severity"], c["title"], x.where, x.name, Rules.text(sample)[0, 200], call, monitor || c["monitor_only"] ? true : false, "")
      end

      # A value inside one string, name or number is data. A value that spans
      # several tokens became part of the statement.
      def sql(v, text, low, dialect, tokens)
        lv = Rules.lower(v)
        a = low.index(lv)
        return nil unless a

        tokens.concat(Rules.sql_tokens(text, dialect)) if tokens.empty?
        weak = nil
        16.times do
          break unless a

          r = span(low, tokens, a, a + lv.length)
          return ["app.sql", lv.strip == low.strip] if r == 2

          weak = ["app.sql", true] if r == 1
          a = low.index(lv, a + 1)
        end
        weak
      end

      # Rates a part of a statement: 0 data, 1 unusual, 2 attack.
      def span(s, tokens, a, b)
        first = tokens.bsearch_index { |x| x[1] > a }
        return 0 unless first

        t = tokens[first..].take_while { |x| x[0] < b }
        return 0 if t.empty?
        return t[0][2] == "c" && a <= t[0][0] ? 2 : 0 if t.length == 1

        crossing = comment = semi = word = statement = call = compare = logic = value = false
        words = 0
        left = right = nil
        t.each_with_index do |(start, stop, kind), i|
          after = t[i + 1]
          case kind
          when "s", "q"
            if start < a || stop > b then crossing = true
            elsif kind == "s" then value = true
            end
          when "c"
            if start >= a then comment = true
            else crossing = true
            end
          when "n" then value = true
          when "w"
            words += 1
            w = s[start...stop]
            if @sets["sql_words"].include?(w)
              word = true
              statement ||= STATEMENT.include?(w)
            end
            call = true if after && s[after[0]] == "(" && after[0] < b
          else
            c = s[start]
            if c == ";" then semi ||= !after.nil?
            elsif "=<>".include?(c)
              compare = true
              left, right = s[t[i - 1][0]...t[i - 1][1]], s[after[0]...after[1]] if i.positive? && after
            elsif "|&".include?(c)
              logic = true if after && after[0] == start + 1 && s[after[0]] == c
            elsif "+*/%-^!~".include?(c) && crossing
              compare = true
            end
          end
        end
        return comment || semi || word || call || compare || logic ? 2 : 1 if crossing
        return 2 if comment || semi || logic
        if word && words == t.length
          return 0 if t.length <= 2

          return statement ? 2 : 1
        end
        return 2 if word || (compare && (value || (left && left == right)))

        compare || call ? 1 : 0
      end

      def dangerous_option?(v)
        Rules.lower(v).split.any? do |w|
          w.start_with?("-") && @lists["dangerous_options"].any? { |o| w == o || w.start_with?("#{o}=") || ((o.end_with?(".") || o.start_with?("-o")) && w.start_with?(o)) }
        end
      end

      # Finds where the value sits in a shell command and whether it could
      # start another command there.
      def shell(v, cmd, platform = "")
        return nil if v.empty? || !cmd.include?(v)

        lead = cmd[/\A[ \t\r\n]*/].length
        first = cmd[lead, v.length] == v
        if SAFE_SHELL.match?(v)
          after = cmd[lead + v.length]
          return first && (after.nil? || " \t\r\n".include?(after)) ? ["app.shell_whole", false] : nil
        end
        windows = platform == "windows"
        if windows
          if (m = NESTED_CMD.match(cmd))
            # cmd /c "...": the outer quotes only hold the command together.
            inner = m.post_match
            stop = inner.rindex('"')
            return shell(v, stop ? inner[0...stop] : inner, platform)
          end
        elsif (m = NESTED.match(cmd))
          # sh -c '...': the quoted part is a command of its own.
          inner = m.post_match
          stop = inner.rindex(m[1])
          f = shell(v, stop ? inner[0...stop] : inner, platform)
          return f if f && f[0] == "app.shell"
        end
        state = quoting(cmd, windows)
        weak = nil
        a = cmd.index(v)
        16.times do
          break unless a

          crossed = false
          (a...(a + v.length)).each do |j|
            c = cmd[j]
            st = state.getbyte(j)
            next if st == 3

            sub = !windows && (c == "`" || (c == "$" && "({".include?(cmd[j + 1] || " ")))
            if st == 1
              crossed ||= c == "'"
              bad = false
            elsif st == 2
              crossed ||= c == '"'
              bad = sub
            elsif (c == ";" && !windows) || "|&\n".include?(c)
              bad = Rules.starts_command?(cmd[(j + 1)..])
            else
              bad = "<>".include?(c) || sub
            end
            return ["app.shell", false] if bad
          end
          return ["app.program_option", false] if state.getbyte(a).zero? && dangerous_option?(v)

          weak = ["app.shell", true] if crossed
          a = cmd.index(v, a + 1)
        end
        weak || (first ? ["app.shell_whole", false] : nil)
      end

      # The quoting before each character: 0 none, 1 in '', 2 in "", 3 behind a
      # backslash.
      def quoting(cmd, windows)
        state = "\0".b * cmd.length
        q = i = 0
        while i < cmd.length
          state.setbyte(i, q)
          c = cmd.getbyte(i)
          if windows
            q = 2 - q if c == 34
          elsif q == 1
            q = 0 if c == 39
          elsif c == 92
            if i + 1 < cmd.length
              i += 1
              state.setbyte(i, 3)
            end
          elsif q == 2
            q = 0 if c == 34
          elsif c == 39
            q = 1
          elsif c == 34
            q = 2
          end
          i += 1
        end
        state
      end

      # Checks a program started with a list of arguments.
      def program(v, args)
        prog = Rules.command_word(Rules.lower(args[0]))
        if @sets["shells"].include?(prog)
          (1...(args.length - 1)).each do |i|
            f = Rules.lower(args[i])
            runs = prog == "cmd" ? ["/c", "/k"].include?(f) : f.length > 1 && f[0] == "-" && f[1] != "-" && f.include?("c")
            return shell(v, args[(i + 1)..].join(" "), prog == "cmd" ? "windows" : "") if runs
          end
        end
        return ["app.shell_whole", false] if v.length > 1 && args[0].strip == v
        return ["app.program_option", false] if args.drop(1).any? { |a| a.length > 1 && a[0] == "-" && a.start_with?(v) && dangerous_option?(a) }

        nil
      end

      def file(v, path)
        vn = v.tr("\\", "/")
        pn = path.tr("\\", "/")
        vn = vn[7..] if Rules.lower(vn[0, 7]) == "file://"
        pn = pn[7..] if Rules.lower(pn[0, 7]) == "file://"
        return nil if vn.length < 2 || pn.empty?
        return ["app.file", false] if vn.include?("\0") && pn.include?(vn)

        if vn.include?("..")
          tail, out = Rules.climb(vn)
          return ["app.file", false] if out && (pn.include?(vn) || (!tail.empty? && (pn == tail || pn.end_with?("/#{tail}"))))
        end
        rel = vn.sub(%r{\A/+}, "")
        return ["app.file_sensitive", false] if !rel.empty? && (pn == rel || pn.end_with?("/#{rel}")) && @sensitive&.match?(Rules.lower("/#{rel}"))

        nil
      end

      def web(v, url, resolved, allow_hosts)
        u = Rules.lower(url).strip
        lv = Rules.lower(v).strip
        return nil if lv.length < 2

        m = SCHEME.match(u)
        return lv.start_with?(m[0]) ? ["app.web_scheme", false] : nil if m && @sets["dangerous_schemes"].include?(m[1])

        host = Rules.host_of(u).b
        return nil if host.empty? || allow_hosts.any? { |a| [host, Rules.host_port(u)].include?(Rules.lower(a).b) }

        c = host_class(host)
        resolved.each do |ip|
          break unless c.empty?

          a = Rules.strict_ip(ip)
          c = Rules.address_class(a) if a
        end
        !c.empty? && Rules.host_from?(lv, host) ? ["app.web", false] : nil
      end

      # Checks a class a deserialiser is about to create.
      def bad_class?(format, text)
        case format
        when "pickle" then @lists["pickle_globals"].any? { |g| text == g || (g.end_with?(".*") && text.start_with?(g[0..-2])) }
        when "java" then @lists["java_classes"].any? { |g| text == g || (g.end_with?(".") && text.start_with?(g)) }
        when "ruby" then (@lists["ruby_classes"] || []).any? { |g| text == g || (g.end_with?("::") && text.start_with?(g)) }
        when "dotnet" then dotnet?(text)
        else false
        end
      end

      def dotnet?(name)
        Rules.lower(name).strip.start_with?(*@lists["dotnet_types"])
      end

      def data(v, text, format)
        return nil if v.length < 4 || (!text.include?(v) && !v.include?(text))

        found = case format
                when "php" then @pat["php_object"].match?(text)
                when "yaml" then @pat["yaml_object"].match?(Rules.lower(text))
                when "node" then @pat["node_function"].match?(text)
                when "json" then text.scan(@pat["json_type"]).any? { |m| dotnet?(m[0]) }
                end
        found ? ["app.deserialize", false] : nil
      end
    end
  end
end
