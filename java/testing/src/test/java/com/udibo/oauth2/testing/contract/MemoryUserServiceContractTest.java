package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.User;
import com.udibo.oauth2.UserService;
import com.udibo.oauth2.testing.MemoryUserService;

class MemoryUserServiceContractTest
    implements UserServiceContract<MemoryUserServiceContractTest.Person> {
  record Person(String id) implements User {}

  @Override
  public UserService<Person> newService() {
    return MemoryUserService.create();
  }

  @Override
  public void addUser(UserService<Person> service, Person user, String username, String password) {
    ((MemoryUserService<Person>) service).register(user, username, Secret.of(password));
  }

  @Override
  public Person user(int seq) {
    return new Person("u" + seq);
  }
}
