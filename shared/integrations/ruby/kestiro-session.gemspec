# frozen_string_literal: true

Gem::Specification.new do |s|
  s.name = "kestiro-session"
  s.version = "0.1.0"
  s.summary = "Mark an AI agent's database work, so Kestiro Recovery can undo exactly that work."
  s.authors = ["Codefreex"]
  s.license = "Apache-2.0"
  s.homepage = "https://kestiro.io"
  s.required_ruby_version = ">= 3.1"
  s.files = Dir["lib/**/*.rb"] + ["README.md"]
end
