# frozen_string_literal: true

# A scenario account store. Production applications own the account transaction.
class IdentityUsers
  User = Data.define(:id, :login, :email)

  def initialize
    @mutex = Mutex.new
    @rows = {}
    @index = {}
  end

  def create(profile, credential)
    insert(profile, credential, nil)
  end

  def insert(profile, credential, legacy)
    @mutex.synchronize do
      login, email = profile.values_at(:login, :email)
      keys = [login]
      keys << email unless email.empty?
      raise Udibo::OAuth2::Identity::Error, "identifier_taken" if keys.any? { |key| @index.key?(key) }

      user = User.new("user-#{@rows.size + 1}".freeze, login.dup.freeze, email.dup.freeze)
      @rows[user.id] = { user: user, credential: credential, legacy: legacy, verified: false, sessions: [] }
      keys.each { |key| @index[key] = user }
      user
    end
  end

  def find_by_identifier(name)
    @mutex.synchronize { @index[name] }
  end

  def find_by_email(email)
    user = find_by_identifier(email)
    user if !email.empty? && user&.email == email
  end

  def email_of(user)
    @mutex.synchronize { @rows.dig(user, :user)&.email }
  end

  def get_credential(user)
    @mutex.synchronize { @rows.dig(user, :credential) }
  end

  def get_legacy_credential(user)
    @mutex.synchronize { @rows.dig(user, :legacy) }
  end

  def set_credential(user, credential)
    @mutex.synchronize { @rows.fetch(user)[:credential] = credential }
  end

  def clear_legacy_credential(user)
    @mutex.synchronize { @rows.fetch(user)[:legacy] = nil }
  end

  def replace_credential(user, expected, replacement, legacy: nil)
    @mutex.synchronize do
      row = @rows[user]
      next false unless row && row[:credential] == expected
      next false if legacy && !row[:legacy]&.matches?(legacy.expose)

      row[:credential] = replacement
      true
    end
  end

  def reset_credential(user, credential)
    @mutex.synchronize do
      row = @rows.fetch(user)
      changed = row.merge(credential: credential, legacy: nil, sessions: [])
      yield if block_given?
      @rows[user] = changed
      row[:sessions].size
    end
  end

  def mark_email_verified(user, email)
    @mutex.synchronize do
      row = @rows[user]
      next false unless row && row[:user].email == email && !email.empty?

      row[:verified] = true
    end
  end

  def sessions(user, count)
    @mutex.synchronize { @rows.fetch(user)[:sessions] = Array.new(count) { Object.new } }
  end

  def snapshot(user)
    @mutex.synchronize { @rows.fetch(user, { verified: false }).dup }
  end
end
