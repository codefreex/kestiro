# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
# frozen_string_literal: true

# Runs a Ruby fuzz target with Ruby alone. A target defines
# fuzz_one_input(data). Ruby's own coverage says which inputs reach new code.
require "coverage"

ROOT_DIR = Dir.pwd
FUZZ_BYTES = ([0, 1, 0x7f, 0x80, 0xff] + " \n\"'\\[{(<-09,:=".bytes).freeze
FUZZ_NUMBERS = %w[0 -1 255 256 65536 2147483648 4294967296 18446744073709551616 1e999].freeze
FUZZ_MAX = 4096

def kestiro_crash(err)
  puts "KESTIRO-CRASH #{err.class}: #{err.message.to_s.scrub("?").split.join(" ")[0, 300]}"
  all = (err.backtrace_locations || []).reject { |l| l.absolute_path == File.expand_path(__FILE__) }
  own = all.select { |l| l.absolute_path.to_s.start_with?("#{ROOT_DIR}/") }
  (own.empty? ? all : own).first(30).each do |l|
    path = own.empty? ? l.path : l.absolute_path.delete_prefix("#{ROOT_DIR}/")
    puts "  at #{l.label.sub(/\A(?:block|rescue|ensure)(?: \(\d+ levels\))? in /, "").tr(" ", "")} #{path}:#{l.lineno}"
  end
  puts "KESTIRO-CRASH-END"
  $stdout.flush
end

def kestiro_mutate(rnd, base, corpus, words)
  d = base.dup.force_encoding(Encoding::BINARY)
  (1 + rnd.rand(4)).times do
    at = rnd.rand(d.bytesize + 1)
    case rnd.rand(11)
    when 0
      i = rnd.rand([d.bytesize, 1].max)
      d.setbyte(i, d.getbyte(i) ^ (1 << rnd.rand(8))) unless d.empty?
    when 1
      d.setbyte(rnd.rand(d.bytesize), FUZZ_BYTES.sample(random: rnd)) unless d.empty?
    when 2 then d.insert(at, rnd.bytes(1 + rnd.rand(8)))
    when 3 then d.slice!(rnd.rand(d.bytesize), 1 + rnd.rand(16)) unless d.empty?
    when 4 then d.insert(at, d.byteslice(rnd.rand(d.bytesize), 1 + rnd.rand(32))) unless d.empty?
    when 5, 6 then d.insert(at, words.sample(random: rnd)) unless words.empty?
    when 7
      w = words.sample(random: rnd)
      d[at, w.bytesize] = w if w
    when 8
      o = corpus.sample(random: rnd)
      d = d.byteslice(0, at) + o.byteslice(rnd.rand(o.bytesize + 1)..) if o
    when 9
      len = d.byteslice(at..)[/\A[0-9]*/n].bytesize
      d[at, len] = FUZZ_NUMBERS.sample(random: rnd).b
    when 10
      next unless rnd.rand(40).zero?

      w = !words.empty? && rnd.rand(2).zero? ? words.sample(random: rnd) : FUZZ_BYTES.sample(random: rnd).chr.b
      return d.insert(at, w * (1 + rnd.rand(60_000 / w.bytesize)))
    end
  end
  d.byteslice(0, [FUZZ_MAX, base.bytesize].max)
end

mode, target, state, limit = ARGV
ARGV.clear
$LOAD_PATH.unshift(File.join(ROOT_DIR, "lib"), ROOT_DIR)
if mode == "replay"
  load File.expand_path(target)
  begin
    send(:fuzz_one_input, File.binread(state))
  rescue Interrupt
    raise
  rescue Exception => e # rubocop:disable Lint/RescueException
    kestiro_crash(e)
    exit!(77)
  end
  exit!(0)
end

Coverage.setup(oneshot_lines: true)
Coverage.resume
load File.expand_path(target)
abort "the target defines no fuzz_one_input(data)" unless respond_to?(:fuzz_one_input, true)
fresh = lambda do
  Coverage.result(stop: false, clear: true).sum { |f, c| f.start_with?("#{ROOT_DIR}/") && !f.include?("/.kestiro-fuzz/") ? c[:oneshot_lines].size : 0 }
end
cov = fresh.call
words = File.readlines("#{state}/dict", chomp: true).map { |l| [l].pack("H*") }.reject(&:empty?)
first = File.readlines("#{state}/first", chomp: true).map { |l| [l].pack("H*") }
todo = words.reverse + first + ["".b] + Dir.children("#{state}/corpus").sort.reverse.map { |n| "#{state}/corpus/#{n}" }.select { |p| File.file?(p) }.map { |p| File.binread(p) }
corpus = []
rnd = Random.new
n = 0
start = said = Process.clock_gettime(Process::CLOCK_MONOTONIC)
last = File.open("#{state}/last", "wb")
last.sync = true
loop do
  data = todo.pop || kestiro_mutate(rnd, (rnd.rand(3).zero? ? corpus : corpus.last(8)).sample(random: rnd) || "".b, corpus, words)
  last.rewind
  last.write(data)
  last.truncate(data.bytesize)
  n += 1
  begin
    send(:fuzz_one_input, data.dup)
  rescue Interrupt
    raise
  rescue Exception => e # rubocop:disable Lint/RescueException
    File.binwrite("#{state}/art/crash-#{n}", data)
    kestiro_crash(e)
    puts "##{n} cov: #{cov}", "stat::number_of_executed_units: #{n}"
    $stdout.flush
    exit!(77)
  end
  new = fresh.call
  if new.positive? || corpus.empty?
    cov += new
    corpus << data
    File.binwrite("#{state}/corpus/in-#{Process.pid}-#{n}", data)
  end
  now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  if now - said > 2
    said = now
    puts "##{n} cov: #{cov}"
    $stdout.flush
  end
  break if now - start > limit.to_f
end
puts "##{n} cov: #{cov}", "stat::number_of_executed_units: #{n}"
$stdout.flush
exit!(0)
