# frozen_string_literal: true

require "udibo/oauth2"

# A read-only resource endpoint. Inject a trusted token reader for this API.
class NotesApi
  OAuth = Udibo::OAuth2

  def initialize(reader, clock: OAuth::Clock.new)
    @resource = OAuth::ResourceServer.new(token_reader: reader, clock: clock)
    @read = OAuth::Scope.parse("notes:read")
  end

  def call(request)
    return OAuth::Response.new(status: 404) unless URI.parse(request.url).path == "/notes"
    return OAuth::Response.new(status: 405) unless request.method == "GET"

    @resource.protect(request, required_scope: @read) do |token|
      body = JSON.generate(subject: token.user&.id, notes: ["Replace the kitchen tap"])
      OAuth::Response.new(status: 200, headers: [%w[content-type application/json], %w[cache-control no-store]], body: body)
    end
  end
end
