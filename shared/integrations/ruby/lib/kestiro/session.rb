# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
# frozen_string_literal: true

require_relative "session/statements"
require_relative "session/libraries"

module Kestiro
  # Marks the work of an AI agent in a database, so that Kestiro Recovery can
  # tell it from the work of people and undo only the agent's changes.
  #
  #   Kestiro::Session.run(ActiveRecord::Base, "ses_42") do
  #     Order.find(7).update!(status: "refunded")
  #   end
  #
  # Works with ActiveRecord, Sequel, and the pg, mysql2, trilogy and sqlite3
  # gems.
  module Session
    ID = %r{\A[A-Za-z0-9][A-Za-z0-9._:@/+=-]{0,127}\z}
    ENGINES = {
      "postgresql" => "postgresql", "postgres" => "postgresql", "postgis" => "postgresql",
      "mysql" => "mysql", "mariadb" => "mysql", "mysql2" => "mysql", "trilogy" => "mysql",
      "sqlite" => "sqlite", "sqlite3" => "sqlite"
    }.freeze
    NOT_RECORDED = /no such table: (main\.)?kestiro_session/
    private_constant :ID, :ENGINES, :NOT_RECORDED

    class << self
      # Runs the block in one transaction that is marked as the agent's, and
      # returns what it returns. When it raises, everything in it is undone. In
      # a transaction that is open already, the block becomes a part of it: only
      # that part is the agent's, and the caller commits. Without a session id it
      # takes the one Kestiro Guard gave this program (KESTIRO_GUARD_SESSION).
      #
      # db is an ActiveRecord class (ActiveRecord::Base, or the model of another
      # database), a Sequel database, or a connection of pg, mysql2, trilogy or
      # sqlite3.
      def run(db, session_id = nil, &work)
        raise ArgumentError, "Kestiro: give the agent's work as a block." unless work

        id = check(session_id)
        library(db).run(db, id, &work)
      end

      # Whether Kestiro records changes in this database (kestiro recover capture).
      def recording?(db)
        library(db).recording?(db)
      end

      # The statements that mark the open transaction, for libraries this gem
      # does not know. engine is postgresql, mysql, mariadb or sqlite.
      def mark_statements(engine, session_id = nil)
        id = check(session_id)
        MARK.fetch(engine_of(engine)).map { |q| q.sub("SESSION") { id } }
      end

      # The statements that end the mark. Run them before the transaction ends.
      def clear_statements(engine)
        CLEAR.fetch(engine_of(engine)).dup
      end

      # Runs the block between the mark and its end; execute runs one statement
      # in the open transaction. last says that the transaction ends right after:
      # PostgreSQL then ends the mark itself, so triggers that wait for the
      # commit are the agent's too. drop closes the connection.
      def marked(engine, id, last, execute, drop)
        engine = engine_of(engine)
        on = done = failed = false
        begin
          mark_statements(engine, id).each(&execute)
          on = true
        rescue StandardError => e
          # SQLite keeps the mark in Kestiro's own table: without it nothing is
          # recorded, and the work just runs.
          raise unless engine == "sqlite" && NOT_RECORDED.match?(e.message)
        end
        result = yield
        CLEAR.fetch(engine).each(&execute) if on && !(last && engine == "postgresql")
        done = true
        result
      rescue Exception # rubocop:disable Lint/RescueException
        failed = true
        raise
      ensure
        clear_early(engine, failed, execute, drop) if on && !done
      end

      def engine_of(name) # :nodoc:
        ENGINES.fetch(name.to_s.downcase) do
          raise ArgumentError, "Kestiro: change history is not available for #{name}. It works with PostgreSQL, MySQL, MariaDB and SQLite."
        end
      end

      private

      def check(id)
        id = ENV["KESTIRO_GUARD_SESSION"] if id.nil? || id.to_s.empty?
        raise ArgumentError, "Kestiro: a session id is required. Pass one, or set KESTIRO_GUARD_SESSION." if id.nil? || id.to_s.empty?
        raise ArgumentError, "Kestiro: a session id has letters, digits and . _ : @ / + = - only, and at most 128 of them." unless ID.match?(id.to_s)

        id.to_s
      end

      # The block failed, or left with break, return or throw.
      def clear_early(engine, failed, execute, drop)
        if engine == "mysql" # the only mark that outlives the transaction
          begin
            CLEAR.fetch(engine).each(&execute)
          rescue StandardError
            drop.call
          end
        elsif !failed
          # The library may keep what was done until here.
          CLEAR.fetch(engine).each(&execute)
        end
      end

      def library(db)
        names = db.class.ancestors.map(&:to_s)
        return ActiveRecordLibrary if db.is_a?(Class) && db.ancestors.map(&:to_s).include?("ActiveRecord::Base")
        return SequelLibrary if names.include?("Sequel::Database")
        return POSTGRESQL if names.include?("PG::Connection")
        return SQLITE if names.include?("SQLite3::Database")
        return MYSQL if names.include?("Mysql2::Client") || names.include?("Trilogy")

        raise ArgumentError, "Kestiro: #{db.is_a?(Class) ? db : db.class} is not a database this gem knows. Pass ActiveRecord::Base, a Sequel database, or a connection of pg, mysql2, trilogy or sqlite3."
      end
    end
  end
end
