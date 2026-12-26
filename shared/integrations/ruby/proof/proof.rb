# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
# frozen_string_literal: true

# Runs the same steps with every library this gem knows, against real databases
# that Kestiro records. The caller (cli/pkg/rewind/helpers_test.go) then checks
# the recorded changes and undoes the agents' work.
require "bundler/setup"
require "uri"
require "active_record"
require "mysql2"
require "pg"
require "sequel"
require "sqlite3"
require "trilogy"
require "kestiro/session"

$stdout.sync = true
Failed = Class.new(StandardError)

def insert(who, kind, number)
  "INSERT INTO work(who, kind, n) VALUES ('#{who}', '#{kind}', #{number})"
end

def change(who)
  "UPDATE work SET n = 99 WHERE who = '#{who}' AND kind = 'person'"
end

def fails
  yield
rescue Failed
  nil
else
  raise "the failure was hidden"
end

# add and update run in the session of whoever calls them.
def steps(who, database, add, update)
  raise "recording is not on" unless Kestiro::Session.recording?(database)

  ses = "proof.#{who.tr('/', '.')}"
  Kestiro::Session.run(database, ses) do
    add.call("agent", 1)
    Kestiro::Session.run(database, "#{ses}.inner") { add.call("inner", 1) }
    add.call("agent", 2)
  end
  fails do
    Kestiro::Session.run(database, ses) do
      add.call("lost", 1)
      raise Failed
    end
  end
  add.call("person", 1)
  Kestiro::Session.run(database, ses) { update.call }
  add.call("person", 1)
  puts "proof #{who}"
end

def driver(who, database, &execute)
  steps(who, database, ->(kind, number) { execute.call(insert(who, kind, number)) }, -> { execute.call(change(who)) })
ensure
  database.close
end

# Every database has its own class, as in an application with several.
def active_record(who, config)
  name = "Shop#{who.gsub(/\W/, '')}"
  base = Object.const_set(name, Class.new(ActiveRecord::Base) { self.abstract_class = true })
  base.establish_connection(config.merge(pool: 1))
  work = Object.const_set("#{name}Work", Class.new(base) { self.table_name = "work" })
  steps(who, base, ->(kind, number) { work.create!(who: who, kind: kind, n: number) }, -> { work.where(who: who, kind: "person").find_each { |w| w.update!(n: 99) } })
  # In the caller's own transaction only the block is the agent's.
  who += "-within"
  base.transaction do
    work.create!(who: who, kind: "person", n: 1)
    Kestiro::Session.run(work, "proof.#{who.tr('/', '.')}") do
      work.create!(who: who, kind: "agent", n: 1)
      Kestiro::Session.run(base, "proof.#{who.tr('/', '.')}.inner") { work.create!(who: who, kind: "inner", n: 1) }
      work.create!(who: who, kind: "agent", n: 2)
      work.where(who: who, kind: "person").update_all(n: 99)
    end
    work.create!(who: who, kind: "person", n: 1)
  end
  puts "proof #{who}"
ensure
  base&.remove_connection
end

def sequel(who, config)
  database = Sequel.connect(config.merge(max_connections: 1))
  work = database[:work]
  steps(who, database, ->(kind, number) { work.insert(who: who, kind: kind, n: number) }, -> { work.where(who: who, kind: "person").update(n: 99) })
ensure
  database&.disconnect
end

def proof(lib, engine)
  who = "ruby/#{lib}/#{engine}"
  return unless who.include?(ENV.fetch("PROOF_ONLY", ""))

  yield who
rescue StandardError, NotImplementedError => e
  puts "failed #{who}: #{e.class}: #{e.message.tr("\n", ' ')} | #{e.backtrace.first(6).join(' | ')}"
end

{ "postgresql" => "PROOF_PG", "mysql" => "PROOF_MYSQL", "mariadb" => "PROOF_MARIADB", "sqlite" => "PROOF_SQLITE" }.each do |engine, variable|
  url = ENV.fetch(variable, "")
  next if url.empty?

  if engine == "sqlite"
    proof("sqlite3", engine) { |who| db = SQLite3::Database.new(url); driver(who, db) { |q| db.execute(q) } }
    proof("activerecord", engine) { |who| active_record(who, { adapter: "sqlite3", database: url }) }
    proof("sequel", engine) { |who| sequel(who, { adapter: "sqlite", database: url }) }
    next
  end

  u = URI(url)
  login = { host: u.host, port: u.port, password: u.password }
  name = u.path.delete_prefix("/")
  if engine == "postgresql"
    login = login.merge(user: u.user, sslmode: "require")
    proof("pg", engine) { |who| db = PG.connect(login.merge(dbname: name)); driver(who, db) { |q| db.exec(q) } }
    proof("activerecord", engine) { |who| active_record(who, login.except(:user).merge(adapter: "postgresql", username: u.user, database: name)) }
    proof("sequel", engine) { |who| sequel(who, login.merge(adapter: "postgres", database: name)) }
    next
  end

  # The test servers sign their own certificates.
  login = login.merge(username: u.user, database: name)
  mysql2 = login.merge(sslverify: false, ssl_mode: :required)
  trilogy = login.merge(ssl: true, ssl_mode: Trilogy::SSL_REQUIRED_NOVERIFY)
  proof("mysql2", engine) { |who| db = Mysql2::Client.new(mysql2); driver(who, db) { |q| db.query(q) } }
  proof("trilogy", engine) { |who| db = Trilogy.new(trilogy); driver(who, db) { |q| db.query(q) } }
  proof("activerecord-mysql2", engine) { |who| active_record(who, mysql2.merge(adapter: "mysql2")) }
  proof("activerecord-trilogy", engine) { |who| active_record(who, trilogy.merge(adapter: "trilogy")) }
  proof("sequel", engine) { |who| sequel(who, mysql2.merge(adapter: "mysql2", user: u.user)) }
end
