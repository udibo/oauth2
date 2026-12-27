package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.IdentityUser;
import com.udibo.oauth2.identity.PasswordCredential;
import java.util.ArrayList;
import java.util.List;

/** What an {@link IdentityUserStoreContract} reset case starts from. */
final class IdentityUserResetSetup<TUser extends IdentityUser> {
  final TUser user;
  final TUser other;
  final List<String> sessions;
  final String otherSession;

  private IdentityUserResetSetup(
      TUser user, TUser other, List<String> sessions, String otherSession) {
    this.user = user;
    this.other = other;
    this.sessions = sessions;
    this.otherSession = otherSession;
  }

  static <TUser extends IdentityUser> IdentityUserResetSetup<TUser> of(
      IdentityUserStoreFixture<TUser> fixture, PasswordCredential credential, boolean legacy)
      throws Exception {
    TUser user = fixture.store().create(fixture.profile(1).profile(), credential);
    TUser other = fixture.store().create(fixture.profile(2).profile(), credential);
    if (legacy) {
      fixture.setLegacyCredential(user.id(), Secret.of("imported-hash-one"));
    }
    List<String> sessions =
        List.of(fixture.startSession(user.id()), fixture.startSession(user.id()));
    return new IdentityUserResetSetup<>(user, other, sessions, fixture.startSession(other.id()));
  }

  List<Boolean> liveness(IdentityUserStoreFixture<TUser> fixture) throws Exception {
    List<Boolean> live = new ArrayList<>();
    for (String id : sessions) {
      live.add(fixture.isSessionLive(id));
    }
    return live;
  }
}
