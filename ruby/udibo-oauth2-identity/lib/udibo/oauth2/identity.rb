# frozen_string_literal: true

require "udibo/oauth2"

# Libraries for Udibo applications.
module Udibo
  # OAuth 2.0 and OpenID Connect for Ruby.
  module OAuth2
    # Identity services for Udibo OAuth2.
    module Identity
    end
  end
end
require_relative "identity/helpers"
require_relative "identity/password"
require_relative "identity/migration"
require_relative "identity/codes"
require_relative "identity/limits"
require_relative "identity/error"
require_relative "identity/service"
require_relative "identity/policy"
require_relative "identity/mfa"
require_relative "identity/mail_store"
require_relative "identity/token_flow"
require_relative "identity/email_otp"
require_relative "identity/mail"
require_relative "identity/routes"
require_relative "identity/cbor"
require_relative "identity/webauthn"
require_relative "identity/passkey_store"
require_relative "identity/passkeys"
require_relative "identity/external"
require_relative "identity/apple_secret"
require_relative "identity/external_profiles"
