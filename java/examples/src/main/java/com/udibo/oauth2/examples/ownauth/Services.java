package com.udibo.oauth2.examples.ownauth;

import com.udibo.oauth2.AuthorizationCodeGrantServices;
import com.udibo.oauth2.ClientService;
import com.udibo.oauth2.DeviceAuthorizationGrantServices;
import com.udibo.oauth2.RefreshTokenGrantServices;
import com.udibo.oauth2.TokenGenerator;
import com.udibo.oauth2.TokenPolicy;
import com.udibo.oauth2.testing.MemoryTokenStore;

/**
 * What the authorization server's grants read. The token store claims codes and device approvals
 * from the plain stores, so a claim and the token save happen in one step; the session-bound
 * wrappers decide what the grants may see.
 *
 * @param clientService the registered clients
 * @param tokenService issued tokens
 * @param tokenPolicy scope caps and lifetimes
 * @param tokenGenerator mints opaque token values
 * @param authorizationCodeService codes, bound to the IDP session that granted each
 * @param deviceAuthorizationService device approvals, bound to the IDP session that gave each
 */
public record Services(
    ClientService<DemoClient, DemoUser> clientService,
    MemoryTokenStore<DemoClient, DemoUser> tokenService,
    TokenPolicy<DemoClient, DemoUser> tokenPolicy,
    TokenGenerator<DemoClient, DemoUser> tokenGenerator,
    SessionBoundCodes authorizationCodeService,
    SessionBoundDevices deviceAuthorizationService)
    implements AuthorizationCodeGrantServices<DemoClient, DemoUser>,
        RefreshTokenGrantServices<DemoClient, DemoUser>,
        DeviceAuthorizationGrantServices<DemoClient, DemoUser> {}
