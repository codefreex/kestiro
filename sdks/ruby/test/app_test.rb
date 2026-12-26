# frozen_string_literal: true

# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

require "minitest/autorun"
require "stringio"
require_relative "../lib/kestiro/protect"

Kestiro::Protect.protect

# What a Rack app sees when the library is in front of it.
class AppTest < Minitest::Test
  # Rack 3: the body can be read once.
  class Once
    def initialize(text)
      @io = StringIO.new(text)
    end

    def read(*args)
      @io.read(*args)
    end
  end

  # An object that answers to any name, as many Ruby libraries have.
  class Anything
    def method_missing(name, *)
      "got #{name}"
    end

    def respond_to_missing?(*)
      true
    end
  end

  def post(input, length)
    env = { "REQUEST_METHOD" => "POST", "PATH_INFO" => "/note", "QUERY_STRING" => "", "CONTENT_TYPE" => "text/plain", "CONTENT_LENGTH" => length.to_s, "rack.input" => input }
    seen = nil
    app = lambda do |e|
      seen = e["rack.input"]
      [200, {}, [seen.read]]
    end
    [Kestiro::Protect::Middleware.new(app).call(env)[2].join, seen]
  end

  def test_a_body_that_can_be_rewound_stays_the_same_object
    input = StringIO.new("name=Anna")
    text, seen = post(input, 9)
    assert_equal "name=Anna", text
    assert_same input, seen
  end

  def test_a_body_that_can_be_read_once_reaches_the_app_whole
    ["name=Anna", "x" * 3_000_000].each do |sent|
      text, = post(Once.new(sent), sent.bytesize)
      assert text == sent, "#{text.bytesize} of #{sent.bytesize} bytes arrived"
    end
  end

  def test_the_watched_methods_stay_private_on_every_object
    %i[system exec spawn open `].each do |name|
      refute_respond_to Object.new, name
      assert_equal "got #{name}", Anything.new.public_send(name, "x")
    end
    assert_equal "4\n", `echo 4`
    assert Kernel.system("exit 0")
  end

  def test_a_call_outside_a_request_is_not_checked
    assert_equal "a;b\n", `echo 'a;b'`
  end
end
