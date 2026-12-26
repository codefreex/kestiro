# frozen_string_literal: true

# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

# A whole Rails app in one file. The gem starts by itself.
require "action_controller/railtie"
require "active_record/railtie"
require "kestiro-protect"
require_relative "../shop"

Object.define_method(:rows) do |sql, *args|
  ActiveRecord::Base.with_connection do |c|
    (args.empty? ? c.exec_query(sql) : c.exec_query(sql, "find", args)).rows.join("\n")
  end
end

class Site < Rails::Application
  config.root = __dir__
  config.eager_load = true
  config.secret_key_base = "only for this test app"
  config.hosts.clear
  config.logger = Logger.new($stderr, level: Logger::ERROR)
  config.load_defaults Rails::VERSION::STRING.to_f
  config.middleware.delete ActionDispatch::HostAuthorization
end

class ShopController < ActionController::API
  def answer
    render plain: SHOP.fetch(params[:what]).call(params)
  end
end

ActiveRecord::Base.establish_connection(ENV.fetch("DATABASE_URL"))
Site.initialize!
Site.routes.draw { match "/:what", to: "shop#answer", via: %i[get post] }
run Site
