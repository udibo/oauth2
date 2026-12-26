# frozen_string_literal: true

module Udibo
  # OAuth clients and resource servers.
  module OAuth2
    # Ask the configured check endpoint about a caller's permissions. Only a
    # literal true for the requested resource authorizes an operation.
    # Pass a string or an array of strings. Omit resource for the caller's scope.
    # @example
    #   oauth = Udibo::OAuth2
    #   transport = lambda do |request, **limits|
    #     oauth::Response.new(status: 200, body: '{"subject":"user-1","results":{"posts:write":true}}')
    #   end
    #   answer = oauth.check_permissions(endpoint: "https://tenant.example/api/check",
    #                                    access_token: oauth::Secret.new("example"),
    #                                    permissions: "posts:write", transport: transport)
    #   answer.fetch("results").fetch("posts:write")
    def self.check_permissions(endpoint:, access_token:, permissions:, resource: nil, transport: NetHttpTransport.new)
      uri = URI.parse(endpoint)
      unless uri.is_a?(URI::HTTPS) && uri.hostname && !uri.userinfo && !uri.fragment
        raise ArgumentError, "invalid permission endpoint"
      end
      raise ArgumentError, "expected a bearer credential" unless access_token.is_a?(Secret) && !access_token.expose.empty?

      single = permissions.is_a?(String)
      names = permissions.is_a?(String) ? [permissions] : permissions
      raise ArgumentError, "expected permission names" unless names.is_a?(Array) && names.all?(String)

      asked = names.map { |name| name.dup.freeze }.freeze
      if !resource.nil? && !(resource.is_a?(Hash) && resource["type"].is_a?(String) && resource["id"].is_a?(String))
        raise ArgumentError, "expected resource type and id"
      end

      target = resource&.slice("type", "id")&.transform_values { |value| value.dup.freeze }&.freeze
      data = { "permissions" => single ? asked.first : asked, "resource" => target }.compact
      request = Request.new(method: "POST", url: endpoint, body: JSON.generate(data),
                            headers: [["authorization", "Bearer #{access_token.expose}"],
                                      ["content-type", "application/json"]])
      response = begin
        transport.call(request, timeout: 10, max_bytes: 65_536)
      rescue StandardError => e
        raise Error.upstream(code: "temporarily_unavailable", cause: e)
      end
      if response.status >= 400
        code = response.status >= 500 ? "temporarily_unavailable" : "server_error"
        raise Error.upstream(code: code, refusal: response)
      end

      permission_answer(response, asked, target)
    rescue URI::InvalidURIError
      raise ArgumentError, "invalid permission endpoint", cause: nil
    end

    def self.permission_answer(response, asked, target)
      refused = Error.upstream(code: "server_error")
      raise refused unless response.status.between?(200, 299) && response.body.bytesize <= 65_536

      text = response.body.dup.force_encoding(Encoding::UTF_8)
      raise refused unless text.valid_encoding?

      answer = JSON.parse(text, object_class: UniqueMembers, allow_duplicate_key: false, freeze: true)
      raise refused unless answer.is_a?(Hash) && answer["subject"].is_a?(String) && !answer["subject"].empty?

      resource = answer["resource"]
      matches = target ? resource.is_a?(Hash) && resource.slice("type", "id") == target : resource.nil?
      raise refused unless matches && answer["results"].is_a?(Hash)

      results = asked.to_h do |name|
        value = answer["results"][name]
        raise refused unless value.equal?(true) || value.equal?(false)

        [name, value]
      end
      { "subject" => answer.fetch("subject"), "resource" => target, "results" => results.freeze }.freeze
    rescue JSON::ParserError
      raise Error.upstream(code: "server_error"), cause: nil
    end
    private_class_method :permission_answer
  end
end
