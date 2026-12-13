# frozen_string_literal: true

require_relative "test_helper"

class AuthorizationTest < Minitest::Test
  Grants = Udibo::OAuth2::Authorization

  def test_input_snapshots_and_string_keys
    role = +"staff"
    org = +"north"
    grants = Grants.from_claims({ "roles" => [role, :admin], permissions: ["write"], "org_id" => org,
                                  "org_slug" => "north-org", "org_roles" => ["editor"] },
                                scope: Udibo::OAuth2::Scope.parse("read write"))
    role.clear
    org.clear

    assert_predicate grants.roles, :frozen?
    assert_predicate grants.organization, :frozen?
    assert grants.role?("staff")
    refute grants.role?("admin")
    refute grants.can?("write")
    assert grants.scope?("write")
    assert_predicate grants, :in_organization?
    assert grants.in_organization?(id: "north")
    assert grants.in_organization?(slug: "north-org")
    assert grants.org_role?("editor")
    assert_nil grants.require!(organization: :any, roles: ["staff"], org_roles: ["editor"])
  end

  def test_configuration
    assert_raises(ArgumentError) { Grants.new(scope: "read") }
    assert_raises(ArgumentError) { Grants.new(roles: ["staff", nil]) }
    assert_raises(ArgumentError) { Grants.new(organization: { slug: "org" }) }
    assert_raises(ArgumentError) { Grants.new.require!(org_roles: [nil]) }
    assert_raises(ArgumentError) { Grants.new.require!(permissions: "staff") }
    assert_raises(ArgumentError) { Grants.new.require!(unrecognized: ["reader"]) }
  end
end
