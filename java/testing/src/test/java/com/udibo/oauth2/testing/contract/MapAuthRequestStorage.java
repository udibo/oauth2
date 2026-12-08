package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.AuthRequestRecord;
import com.udibo.oauth2.AuthRequestStorage;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import org.jspecify.annotations.Nullable;

/** A store over a shared map, standing in for a durable store several handles connect to. */
class MapAuthRequestStorage implements AuthRequestStorage {
  final ConcurrentMap<String, AuthRequestRecord> map;

  MapAuthRequestStorage(ConcurrentMap<String, AuthRequestRecord> map) {
    this.map = map;
  }

  MapAuthRequestStorage() {
    this(new ConcurrentHashMap<>());
  }

  @Override
  public @Nullable AuthRequestRecord get(String state) {
    return map.get(state);
  }

  @Override
  public void set(String state, AuthRequestRecord record) {
    map.put(state, record);
  }

  @Override
  public @Nullable AuthRequestRecord take(String state) {
    return map.remove(state);
  }

  @Override
  public void delete(String state) {
    map.remove(state);
  }

  @Override
  public void clear() {
    map.clear();
  }
}
