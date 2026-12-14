# frozen_string_literal: true

require "puma"
require_relative "app"

password = Udibo::OAuth2::Secret.new(ENV.fetch("NOTES_PASSWORD"))
host = "127.0.0.1"
app = nil
server = Puma::Server.new(->(env) { app.call(env) })
listener = server.add_tcp_listener(host, Integer(ENV.fetch("PORT", "9292")))
origin = "http://#{host}:#{listener.local_address.ip_port}"
app = NotesApp.new(origin: origin, password: password)
thread = server.run
puts origin
$stdout.flush
trap("TERM") { server.stop }
trap("INT") { server.stop }
thread.join
