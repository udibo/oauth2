# frozen_string_literal: true

if ENV["COVERAGE"]
  require "simplecov"
  require "simplecov_json_formatter"
  SimpleCov.start do
    formatter SimpleCov::Formatter::JSONFormatter
    cover "udibo-*/lib/**/*.rb"
  end
end

require "minitest/autorun"
require "udibo/oauth2"
require "udibo/oauth2/identity"
require "udibo/oauth2/rails"
require "udibo/oauth2/testing"

require_relative "contract_reporter" if ENV["CONTRACT_COVERAGE"]
