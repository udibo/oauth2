package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.User;
import com.udibo.oauth2.testing.MemoryClientService;
import com.udibo.oauth2.testing.MemoryUserService;
import org.jspecify.annotations.Nullable;

class MemoryClientServiceContractTest
    implements ClientServiceContract<
        MemoryClientServiceContractTest.App, MemoryClientServiceContractTest.Person> {
  record App(String id) implements Client {}

  record Person(String id) implements User {}

  @Override
  public Fixture<App, Person> newFixture() {
    MemoryUserService<Person> users = MemoryUserService.create();
    MemoryClientService<App, Person> clients = MemoryClientService.create(users);
    return new Fixture<>() {
      @Override
      public MemoryClientService<App, Person> clientService() {
        return clients;
      }

      @Override
      public void addUser(Person user, String password) {
        users.register(user, "user-" + user.id(), Secret.of(password));
      }

      @Override
      public void addClient(App client, @Nullable String secret, @Nullable String userId) {
        clients.register(client, secret == null ? null : Secret.of(secret), userId);
      }
    };
  }

  @Override
  public App client(int seq) {
    return new App("client-" + seq);
  }

  @Override
  public Person user(int seq) {
    return new Person("u" + seq);
  }
}
