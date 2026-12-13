# frozen_string_literal: true

module Udibo
  module OAuth2
    # Client stores implement get(id), get_authenticated(id, secret) and
    # get_user(client). Missing clients and failed authentication return nil.
    module ClientService
    end

    # User stores implement get(id) and get_authenticated(username, password).
    # The returned application's user has a string id used as the subject.
    module UserService
    end
  end
end
