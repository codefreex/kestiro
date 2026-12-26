# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
# frozen_string_literal: true

module Kestiro
  module Session
    module ActiveRecordLibrary # :nodoc:
      def self.run(model, id)
        model.connection_pool.with_connection do |c|
          last = !c.transaction_open?
          model.transaction(requires_new: true) do
            Session.marked(c.adapter_name, id, last, c.method(:execute), -> { c.disconnect! }) { yield c }
          end
        end
      end

      def self.recording?(model)
        model.connection_pool.with_connection do |c|
          c.select_value(RECORDING.fetch(Session.engine_of(c.adapter_name))).to_i.positive?
        end
      end
    end

    module SequelLibrary # :nodoc:
      def self.run(db, id)
        last = !db.in_transaction?
        db.transaction(savepoint: true) do
          drop = -> { db.synchronize { |c| db.disconnect_connection(c) } }
          Session.marked(db.database_type, id, last, db.method(:run), drop) { yield db }
        end
      end

      def self.recording?(db)
        db.fetch(RECORDING.fetch(Session.engine_of(db.database_type))).single_value.to_i.positive?
      end
    end

    # A connection of a driver: this gem opens and ends the transaction. With
    # break, return or throw the block is undone, as with an error.
    class Driver # :nodoc:
      @points = 0
      @lock = Mutex.new

      def self.point
        @lock.synchronize { "kestiro_#{@points += 1}" }
      end

      def initialize(engine, begin_text, execute, open, close)
        @engine = engine
        @begin = begin_text
        @execute = execute
        @open = open
        @close = close
      end

      def run(db, id)
        point = Driver.point if @open.call(db)
        execute = ->(q) { @execute.call(db, q) }
        execute.call(point ? "SAVEPOINT #{point}" : @begin)
        db.instance_variable_set(:@kestiro_open, true) unless point
        done = false
        result = Session.marked(@engine, id, !point, execute, -> { @close.call(db) }) { yield db }
        execute.call(point ? "RELEASE SAVEPOINT #{point}" : "COMMIT")
        done = true
        result
      ensure
        undo(db, point ? "ROLLBACK TO SAVEPOINT #{point}" : "ROLLBACK") if done == false
        db.instance_variable_set(:@kestiro_open, false) unless point
      end

      def recording?(db)
        row = @execute.call(db, RECORDING.fetch(@engine)).first
        (row.respond_to?(:values) ? row.values : row).first.to_i.positive?
      end

      private

      def undo(db, text)
        @execute.call(db, text)
      rescue StandardError
        @close.call(db) # what failed first is the error to show
      end
    end
    private_constant :Driver

    POSTGRESQL = Driver.new("postgresql", "BEGIN", ->(db, q) { db.exec(q) }, ->(db) { db.transaction_status != 0 }, ->(db) { db.close })
    SQLITE = Driver.new("sqlite", "BEGIN IMMEDIATE", ->(db, q) { db.execute(q) }, ->(db) { db.transaction_active? }, ->(db) { db.close })
    # mysql2 and trilogy do not say whether a transaction is open, so only
    # blocks of this gem are known to be inside one another.
    MYSQL = Driver.new("mysql", "START TRANSACTION", ->(db, q) { db.query(q) }, ->(db) { db.instance_variable_get(:@kestiro_open) }, ->(db) { db.close })
    private_constant :POSTGRESQL, :SQLITE, :MYSQL
  end
end
