# frozen_string_literal: true

require "udibo/http_error"

# Libraries for Udibo applications.
module Udibo
  # OAuth 2.0 and OpenID Connect for Ruby.
  module OAuth2
  end
end

require_relative "oauth2/strict_json"
require_relative "oauth2/protocol"
require_relative "oauth2/scope"
require_relative "oauth2/authorization"
require_relative "oauth2/secret"
require_relative "oauth2/text"
require_relative "oauth2/basic"
require_relative "oauth2/values"
require_relative "oauth2/error"
require_relative "oauth2/crypto"
require_relative "oauth2/sealer"
require_relative "oauth2/clock"
require_relative "oauth2/jwt"
require_relative "oauth2/signing_key"
require_relative "oauth2/signing_provider"
require_relative "oauth2/discovery"
require_relative "oauth2/services"
require_relative "oauth2/authorization_code"
require_relative "oauth2/token_policy"
require_relative "oauth2/jwt_generator"
require_relative "oauth2/replay"
require_relative "oauth2/device"
require_relative "oauth2/token"
require_relative "oauth2/uri_rules"
require_relative "oauth2/redirect_uri"
require_relative "oauth2/http"
require_relative "oauth2/request_logger"
require_relative "oauth2/transport"
require_relative "oauth2/permissions"
require_relative "oauth2/auth_request_storage"
require_relative "oauth2/token_storage"
require_relative "oauth2/direct_client"
require_relative "oauth2/dpop"
require_relative "oauth2/resource_server"
require_relative "oauth2/token_readers"
require_relative "oauth2/authentication_request"
require_relative "oauth2/authorization_flow"
require_relative "oauth2/additional_grants"
require_relative "oauth2/authorization_server"
require_relative "oauth2/browser"
require_relative "oauth2/browser_client"
require_relative "oauth2/session_store"
require_relative "oauth2/bff"
