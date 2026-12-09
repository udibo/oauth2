package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.AuthorizationCodeService;
import com.udibo.oauth2.AuthorizationCodeTokenStore;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.User;
import java.util.Objects;

/**
 * The services {@link CodeExchangeContract} builds for each case: the code store {@code
 * exchangeCode} claims from, and the token store under test.
 *
 * @param authorizationCodeService the code service
 * @param tokenService the token store under test
 * @param <C> the application's client type
 * @param <U> the application's user type
 * @param <S> the store type
 */
public record CodeExchangeContractServices<
    C extends Client, U extends User, S extends AuthorizationCodeTokenStore<C, U>>(
    AuthorizationCodeService<C, U> authorizationCodeService, S tokenService) {
  /** Checks the fields. */
  public CodeExchangeContractServices {
    Objects.requireNonNull(authorizationCodeService, "authorizationCodeService");
    Objects.requireNonNull(tokenService, "tokenService");
  }
}
