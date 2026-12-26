# frozen_string_literal: true

# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

require "minitest/autorun"
require_relative "../lib/kestiro/protect"

SPEC = File.expand_path("../../spec", __dir__)

class VectorsTest < Minitest::Test
  include Kestiro::Protect

  def spec(name)
    JSON.parse(File.read(File.join(SPEC, name), encoding: "UTF-8"))
  end

  def inputs(items)
    (items || []).map { |x| Rules::Input.new(x["where"], x["name"] || "", x["value"]) }
  end

  def rules
    @rules ||= Rules.new(JSON.parse(File.read(rules_file, encoding: "UTF-8")))
  end

  def rules_file
    File.expand_path("../lib/kestiro/protect/rules.json", __dir__)
  end

  def test_rules_are_the_shared_file
    assert_equal File.binread(File.join(SPEC, "rules.json")), File.binread(rules_file)
  end

  def test_request_cases
    wrong = spec("vectors.json")["request"].filter_map do |c|
      got = rules.scan_request(inputs([c["input"]])).map(&:rule).sort
      [c["input"]["value"], c["rules"], got] if got != (c["rules"] || [])
    end
    assert_empty wrong
  end

  def test_REQ_MON002_call_cases
    wrong = spec("vectors.json")["calls"].filter_map do |c|
      call = c["call"]
      h = rules.check_call(inputs(c["inputs"]), call["kind"], call["text"] || "", **call.reject { |k, _| %w[kind text].include?(k) }.transform_keys(&:to_sym))
      got = [h ? h.rule : "", h ? h.monitor_only : false]
      [c["note"], call, c["inputs"], got] if got != [c["want"], c["monitor_only"] || false]
    end
    assert_empty wrong
  end

  def test_REQ_MON003_settings_cases
    v = spec("settings-vectors.json")
    key = v["public_key"].unpack1("m0")
    assert_equal ["app_test", "0123456789abcdef0123456789abcdef", key], Signed.token(v["token"])
    c = Signed.config(v["signed"], key)
    assert_raises(ArgumentError) { Signed.config(v["changed"], key) }
    assert_raises(ArgumentError) { Signed.rules(v["as_rules"], [key]) }
    fresh = Signed.rules(v["new_rules"], ["\0" * 32, key])
    assert_equal [2, 1], [fresh.version, fresh.scan_request([Rules::Input.new("query", "q", "a new-attack!")]).length]
    v["modes"].each { |m| assert_equal m["want"], c.mode_for(m["method"], m["path"], m["call"], m["rule"], m["category"]), m.to_s }
    v["temp"].each { |t| assert_equal t["want"] || [], c.match_temp(rules, t["method"], t["path"], inputs(t["inputs"])).map(&:rule), t["note"] }
  end
end
