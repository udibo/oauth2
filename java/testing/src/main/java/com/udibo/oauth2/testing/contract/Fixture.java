package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.AuthorizationCodeTokenStore;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.User;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** One code-exchange case's services, barrier, and the verifiers of the codes it saved. */
final class Fixture<C extends Client, U extends User, S extends AuthorizationCodeTokenStore<C, U>> {
  final CodeExchangeContractServices<C, U, S> services;
  final HoldPoint barrier;
  final Map<String, String> verifiers = new ConcurrentHashMap<>();

  Fixture(CodeExchangeContractServices<C, U, S> services, HoldPoint barrier) {
    this.services = services;
    this.barrier = barrier;
  }
}
