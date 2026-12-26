# frozen_string_literal: true

# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

require "kestiro/protect"
require "pg"
require "sinatra/base"
require_relative "../shop"

Object.define_method(:rows) do |sql, *args|
  c = Thread.current[:db] ||= PG.connect(ENV.fetch("DATABASE_URL"))
  (args.empty? ? c.exec(sql) : c.exec_params(sql, args)).column_values(0).join("\n")
end

class Site < Sinatra::Base
  set :environment, :production
  set :host_authorization, { permitted_hosts: [] }

  handler = lambda do
    q = params
    q = q.merge(JSON.parse(request.body.read)) if request.media_type == "application/json"
    content_type "text/plain"
    SHOP.fetch(params["what"]).call(q)
  end
  get("/:what", &handler)
  post("/:what", &handler)
end

use Kestiro::Protect::Middleware
run Site
