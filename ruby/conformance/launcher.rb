# frozen_string_literal: true

require "optparse"

# Runs a harness as its own process until a signal, or until stdin closes.
module Launcher
  def self.run(harness)
    port = 0
    watch = false
    OptionParser.new do |parser|
      parser.on("--port PORT", Integer) { |value| port = value }
      parser.on("--exit-with-stdin") { watch = true }
    end.parse!
    app = harness.new
    target = app.start(port: port)
    signals = Queue.new
    %w[INT TERM].each { |name| Signal.trap(name) { signals << true } }
    if watch
      Thread.new do
        $stdin.read
        signals << true
      end
    end
    $stdout.sync = true
    puts "Listening on #{target}"
    signals.pop
    app.stop
  end
end
