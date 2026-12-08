package com.udibo.oauth2.testing.contract;

/** A test body run against one storage handle. */
@FunctionalInterface
interface StorageBody<S> {
  void run(S storage) throws Exception;
}
