# frozen_string_literal: true

require_relative "test_helper"

class ErrorTest < Minitest::Test
  Error = Udibo::OAuth2::Error
  FORMATS = %i[oauth2 problem_details].freeze

  def test_catalog
    SharedInputs.spec("errors").fetch("errors").each do |row|
      error = Error.new(code: row.fetch("code"))

      assert_equal row.fetch("status"), error.status
      assert_equal row.fetch("default_description"), error.description
    end
  end

  def test_responses
    SharedInputs.vector("error-responses").fetch("cases").each do |row|
      error = Error.new(code: row.fetch("code"), message: row["message"], uri: row["error_uri"],
                        extensions: row.fetch("extensions", {}))
      FORMATS.each do |format|
        status, fields, body = error.to_rack(format: format)
        expected = row.fetch(format.to_s)

        assert_equal row.fetch("status"), status
        assert_equal expected.fetch("content_type"), fields.fetch("content-type")
        assert_equal expected.fetch("body"), JSON.parse(body.join)
      end
    end
  end

  def test_outer_exception
    local = Error.new(code: "invalid_client", headers: { "set-cookie" => "ignored" })

    assert_empty local.headers
    assert_same local, Error.at_boundary(local)
    raise local
  rescue Error
    begin
      raise IOError
    rescue IOError => e
      assert_same local, e.cause
      assert_same e, Error.at_boundary(e).cause
      assert_equal "server_error", Error.at_boundary(e).code
    end
  end

  def test_origin
    upstream = Error.upstream(code: "invalid_grant")

    assert_predicate upstream, :upstream?
    assert_same upstream, Error.at_boundary(upstream).cause
    assert_equal Error.at_boundary(upstream).to_rack, upstream.to_rack
    assert_raises(ArgumentError) { Error.new(code: "unknown") }
    assert_raises(ArgumentError) { upstream.to_rack(format: :unknown) }
  end
end
