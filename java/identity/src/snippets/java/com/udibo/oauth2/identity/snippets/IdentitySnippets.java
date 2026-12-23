package com.udibo.oauth2.identity.snippets;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.IdentifierResolver;
import com.udibo.oauth2.identity.IdentityUserStore;
import com.udibo.oauth2.identity.PasswordCredential;
import com.udibo.oauth2.identity.PasswordIdentityService;
import com.udibo.oauth2.identity.UserLookup;
import com.udibo.oauth2.identity.external.AppleClientSecretOptions;
import com.udibo.oauth2.identity.external.AppleProvider;
import com.udibo.oauth2.identity.external.ExternalAuthException;
import com.udibo.oauth2.identity.external.ExternalProvider;
import com.udibo.oauth2.identity.external.OAuth2ProfileMapping;
import com.udibo.oauth2.identity.external.OAuth2Provider;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** Javadoc samples for the identity artifact. */
final class IdentitySnippets {
  private IdentitySnippets() {}

  /** The application's user record in the samples. */
  record Account(String id) {}

  /** The application's user lookups. */
  interface Accounts {
    UserLookup<Account> byEmail();

    UserLookup<Account> byUsername();
  }

  static Optional<Account> resolver(Accounts users, Map<String, String> form) throws Exception {
    // @start region="identifier-resolver"
    IdentifierResolver<Account> resolver =
        IdentifierResolver.<Account>builder()
            .email(users.byEmail())
            .username(users.byUsername())
            .build();
    Optional<Account> user = resolver.resolve(form.get("identifier"));
    // @end
    return user;
  }

  static void passwords(IdentityUserStore<?> store, String userId, Secret password)
      throws Exception {
    // @start region="passwords"
    PasswordIdentityService passwords = new PasswordIdentityService();
    PasswordCredential credential = passwords.hash(password);
    if (passwords.verify(password, credential) && passwords.needsRehash(credential)) {
      store.setCredential(userId, passwords.hash(password));
    }
    // @end
  }

  static ExternalProvider apple(String teamId, String keyId, Secret p8) {
    // @start region="apple"
    ExternalProvider apple =
        AppleProvider.builder(
                AppleClientSecretOptions.builder(teamId, keyId, "com.example.web", p8).build())
            .build();
    // @end
    return apple;
  }

  static AppleClientSecretOptions appleKeys(String teamId, String keyId, String p8Pem) {
    // @start region="apple-keys"
    AppleClientSecretOptions keys =
        AppleClientSecretOptions.builder(teamId, keyId, "com.example.web", Secret.of(p8Pem))
            .build();
    // @end
    return keys;
  }

  static ExternalProvider gitlab(String clientId, Secret clientSecret)
      throws ExternalAuthException {
    // @start region="oauth2-provider"
    ExternalProvider gitlab =
        OAuth2Provider.builder("gitlab", "GitLab")
            .authorizationEndpoint("https://gitlab.com/oauth/authorize")
            .tokenEndpoint("https://gitlab.com/oauth/token")
            .userInfoEndpoint("https://gitlab.com/api/v4/user")
            .client(clientId, clientSecret)
            .scopes(List.of("read_user"))
            .mapProfile(
                (profile, tokens) -> OAuth2ProfileMapping.of(String.valueOf(profile.get("id"))))
            .build();
    // @end
    return gitlab;
  }
}
