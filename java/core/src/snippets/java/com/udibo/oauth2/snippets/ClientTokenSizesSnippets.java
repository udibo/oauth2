package com.udibo.oauth2.snippets;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientTokenSizes;
import com.udibo.oauth2.SigningKeyProvider;
import java.util.Map;

/** Javadoc samples for {@link ClientTokenSizes}. */
final class ClientTokenSizesSnippets {
  private ClientTokenSizesSnippets() {}

  static ClientTokenSizes check(Client client, SigningKeyProvider signingKeys) throws Exception {
    // @start region="check"
    ClientTokenSizes sizes =
        ClientTokenSizes.check(
            client,
            ClientTokenSizes.Options.builder(signingKeys, "https://auth.example.com")
                .idTokenClaims(Map.of("name", "Ada Lovelace", "email", "ada@example.com"))
                .build());
    // @end
    return sizes;
  }
}
