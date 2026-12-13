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
require_relative "identity/password"
require_relative "identity/migration"
require_relative "identity/codes"
