# frozen_string_literal: true

# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

# What a careless shop does with request values. prove.py attacks it.

require "erb"
require "json"
require "net/http"
require "open3"
require "yaml"

Note = Struct.new(:text)

SHOP = {
  "hello" => ->(q) { "Hello #{q['name']}" },
  "items" => ->(q) { rows("SELECT name FROM items WHERE id = #{q['id']}") },
  "find" => ->(q) { rows("SELECT name FROM items WHERE name = $1", q["name"]) },
  "ping" => ->(q) { `echo pinging #{q['host']}` },
  "file" => ->(q) { File.read(File.join(ENV.fetch("DOCS"), q["name"])) },
  "fetch" => ->(q) { Net::HTTP.get(URI(q["url"])) },
  "partners" => ->(_) { Net::HTTP.get(URI("#{ENV.fetch('INSIDE')}/partners")) },
  "greet" => ->(q) { ERB.new("Hello #{q['name']}").result },
  "load" => ->(q) { Marshal.load(q["data"].unpack1("m")).inspect },
  "note" => ->(q) { "saved #{q['text'].length}" }
}.freeze
