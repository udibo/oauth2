package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.IdentityUser;
import com.udibo.oauth2.identity.PasswordCredential;
import java.util.ArrayList;
import java.util.List;

/** What an {@link IdentityUserStoreContract} reset case starts from. */
final class IdentityUserResetSetup<U extends IdentityUser> {
  final U user;
  final U other;
  final List<String> sessions;
  final String otherSession;

  private IdentityUserResetSetup(U user, U other, List<String> sessions, String otherSession) {
    this.user = user;
    this.other = other;
    this.sessions = sessions;
    this.otherSession = otherSession;
  }

  static <U extends IdentityUser> IdentityUserResetSetup<U> of(
      IdentityUserStoreFixture<U> fixture, PasswordCredential credential, boolean legacy)
      throws Exception {
    U user = fixture.store().create(fixture.profile(1).profile(), credential);
    U other = fixture.store().create(fixture.profile(2).profile(), credential);
    if (legacy) {
      fixture.setLegacyCredential(user.id(), Secret.of("imported-hash-one"));
    }
    List<String> sessions =
        List.of(fixture.startSession(user.id()), fixture.startSession(user.id()));
    return new IdentityUserResetSetup<>(user, other, sessions, fixture.startSession(other.id()));
  }

  List<Boolean> liveness(IdentityUserStoreFixture<U> fixture) throws Exception {
    List<Boolean> live = new ArrayList<>();
    for (String id : sessions) {
      live.add(fixture.isSessionLive(id));
    }
    return live;
  }
}
