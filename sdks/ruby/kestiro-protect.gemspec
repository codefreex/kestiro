# frozen_string_literal: true

Gem::Specification.new do |s|
  s.name = "kestiro-protect"
  s.version = "0.1.0"
  s.summary = "Stops attacks inside a Ruby app, at the call they reach"
  s.authors = ["Codefreex"]
  s.homepage = "https://kestiro.io"
  s.license = "Apache-2.0"
  s.required_ruby_version = ">= 3.0"
  s.files = Dir["lib/**/*", "LICENSE", "README.md"]
  s.metadata = { "rubygems_mfa_required" => "true" }
end
