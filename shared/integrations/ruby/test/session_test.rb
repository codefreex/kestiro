# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
# frozen_string_literal: true

# Without a database server; SQLite in memory when the sqlite3 gem is there:
# ruby test/session_test.rb. The proof folder runs every library against real
# servers.
require "json"
require "minitest/autorun"
require_relative "../lib/kestiro/session"

class SessionTest < Minitest::Test
  S = Kestiro::Session

  def test_statements_are_the_shared_ones
    shared = JSON.parse(File.read(File.join(__dir__, "..", "..", "statements.json")))
    %w[postgresql mysql sqlite].each do |engine|
      assert_equal shared[engine]["mark"], S::MARK[engine]
      assert_equal shared[engine]["clear"], S::CLEAR[engine]
      assert_equal shared[engine]["recording"], S::RECORDING[engine]
    end
    assert_raises(ArgumentError) { S.mark_statements("oracle", "ses_1") }
  end

  def test_session_id_is_checked
    ENV.delete("KESTIRO_GUARD_SESSION")
    ["a'b", "a b", "", nil, "a\n", "x" * 129, "'; DROP TABLE work; --"].each do |bad|
      assert_match(/session id/, assert_raises(ArgumentError) { S.mark_statements("mysql", bad) }.message)
    end
    ENV["KESTIRO_GUARD_SESSION"] = "ses_env"
    assert S.mark_statements("MariaDB").first.end_with?("'ses_env'")
  ensure
    ENV.delete("KESTIRO_GUARD_SESSION")
  end

  # The mark must not stay behind, however the block ends.
  def test_order_of_statements
    seen = []
    execute = ->(q) { seen << (q.include?("ses_a") ? :mark : :clear) }
    drop = -> { seen << :drop }
    run = lambda do |engine, last, &work|
      seen.clear
      S.marked(engine, "ses_a", last, execute, drop, &work)
    end
    run.call("mysql", true) { seen << :work }
    assert_equal %i[mark work clear], seen
    run.call("postgresql", true) { seen << :work }
    assert_equal %i[mark work], seen
    assert_raises(RuntimeError) { run.call("mysql", true) { raise "no" } }
    assert_equal %i[mark clear], seen
    assert_raises(RuntimeError) { run.call("postgresql", false) { raise "no" } }
    assert_equal %i[mark], seen
    catch(:out) { run.call("postgresql", false) { throw :out } }
    assert_equal %i[mark clear], seen
  end

  def test_only_the_agents_work_is_marked
    db = database(true) or skip "the sqlite3 gem is not installed"
    add = ->(kind) { db.execute("INSERT INTO work(kind) VALUES (?)", [kind]) }
    assert S.recording?(db)
    assert_equal 7, S.run(db, "ses_a") {
      add.call("agent")
      S.run(db, "ses_b") { add.call("inner") }
      assert_raises(RuntimeError) { S.run(db, "ses_c") { add.call("lost"); raise "no" } }
      catch(:out) { S.run(db, "ses_c") { add.call("lost"); throw :out } }
      add.call("agent")
      7
    }
    add.call("person")
    assert_raises(RuntimeError) { S.run(db, "ses_a") { add.call("lost"); raise "stop" } }
    add.call("person")
    db.transaction do
      add.call("person")
      S.run(db, "ses_d") { add.call("agent") }
      add.call("person")
    end
    got = db.execute("SELECT session, actor, txid FROM history ORDER BY id")
    assert_equal [["ses_a", "agent", 1], ["ses_b", "agent", 1], ["ses_a", "agent", 1], [nil, nil, 1], [nil, nil, 1], [nil, nil, 1], ["ses_d", "agent", 2], [nil, nil, 2]], got
  end

  def test_without_kestiro_the_work_just_runs
    db = database(false) or skip "the sqlite3 gem is not installed"
    refute S.recording?(db)
    S.run(db, "ses_a") { db.execute("INSERT INTO work(kind) VALUES ('agent')") }
    assert_equal [[1]], db.execute("SELECT count(*) FROM work")
  end

  private

  # What Kestiro sets up on SQLite, reduced to what the mark touches.
  def database(with_kestiro)
    begin
      require "sqlite3"
    rescue LoadError
      return nil
    end
    db = SQLite3::Database.new(":memory:")
    db.execute("CREATE TABLE work(id INTEGER PRIMARY KEY, kind TEXT)")
    db.execute("CREATE TABLE history(id INTEGER, session TEXT, actor TEXT, txid INTEGER)")
    if with_kestiro
      db.execute("CREATE TABLE kestiro_session(id INTEGER PRIMARY KEY CHECK (id = 1), session_id TEXT, actor TEXT, txid INTEGER NOT NULL DEFAULT 0)")
      db.execute("INSERT INTO kestiro_session(id) VALUES (1)")
      db.execute("CREATE TRIGGER work_ai AFTER INSERT ON work BEGIN INSERT INTO history SELECT NEW.id, session_id, actor, txid FROM kestiro_session; END")
    end
    db
  end
end
