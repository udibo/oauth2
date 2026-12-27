package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.AuthorizationCodeTokenStore;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.User;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** One code-exchange case's services and the verifiers of the codes it saved. */
final class Fixture<
    TClient extends Client,
    TUser extends User,
    TStore extends AuthorizationCodeTokenStore<TClient, TUser>> {
  final CodeExchangeContractServices<TClient, TUser, TStore> services;
  final Map<String, String> verifiers = new ConcurrentHashMap<>();

  Fixture(CodeExchangeContractServices<TClient, TUser, TStore> services) {
    this.services = services;
  }
}
