package com.udibo.oauth2.examples.ownauth;

import com.udibo.oauth2.bff.LogoutCriteria;
import com.udibo.oauth2.bff.MemorySessionStore;
import com.udibo.oauth2.identity.RevocableSessionService;
import com.udibo.oauth2.testing.MemoryTokenStore;

/**
 * Ends a user's sessions when their password changes: the IDP sign-in sessions, the BFF sessions,
 * and every code, device approval and token issued to them, whichever client holds it.
 */
public final class AppSessions implements RevocableSessionService {
  private final IdpSessions idp;
  private final SessionBoundCodes codes;
  private final SessionBoundDevices devices;
  private final MemoryTokenStore<DemoClient, DemoUser> tokens;
  private final MemorySessionStore bffSessions;

  /**
   * Sessions over the app's stores.
   *
   * @param idp the IDP sign-in sessions
   * @param codes the authorization codes
   * @param devices the device approvals
   * @param tokens the access and refresh tokens
   * @param bffSessions the BFF's sessions
   */
  public AppSessions(
      IdpSessions idp,
      SessionBoundCodes codes,
      SessionBoundDevices devices,
      MemoryTokenStore<DemoClient, DemoUser> tokens,
      MemorySessionStore bffSessions) {
    this.idp = idp;
    this.codes = codes;
    this.devices = devices;
    this.tokens = tokens;
    this.bffSessions = bffSessions;
  }

  /**
   * Signs {@code userId} out of the app everywhere but their IDP sessions and answers how many BFF
   * sessions ended. Codes and approvals go first: an exchange claims one and saves its tokens in
   * one step, so it either loses its claim or has saved its tokens before they are revoked.
   *
   * @param userId the user
   * @return how many BFF sessions ended
   * @throws Exception when a store fails
   */
  public int endAppSessions(String userId) throws Exception {
    codes.revokeAllByUser(userId);
    devices.revokeAllByUser(userId);
    tokens.revokeByUser(userId);
    return Math.toIntExact(bffSessions.destroyByLogout(new LogoutCriteria(userId, null)));
  }

  @Override
  public int revokeAllByUser(String userId) throws Exception {
    return idp.revokeUser(userId, null) + endAppSessions(userId);
  }

  @Override
  public int revokeOthers(String userId, String keepSessionId) throws Exception {
    return idp.revokeUser(userId, keepSessionId) + endAppSessions(userId);
  }
}
