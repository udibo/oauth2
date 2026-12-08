package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.User;
import java.util.List;

/** The token-reader contract against a reader of a client's own opaque token. */
class ClientTokenReaderContractTest
    implements TokenReaderContract<
        ClientTokenReaderContractTest.App, ClientTokenReaderContractTest.Member> {
  record App(String id) implements Client {}

  record Member(String id) implements User {}

  @Override
  public Fixture<App, Member> newFixture() {
    return new Fixture<>(
        access ->
            access.equals("opaque")
                ? Token.<App, Member>builder(Secret.of(access), new App("svc")).build()
                : null,
        "opaque",
        "svc",
        null,
        null,
        List.of("other"));
  }
}
