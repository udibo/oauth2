package com.udibo.oauth2;

/** Invariant checks for the fuzz targets: a broken one is a finding. */
public final class Fuzz {
  private Fuzz() {}

  /**
   * Fails when {@code holds} is false.
   *
   * @param holds the invariant
   * @param what what broke
   * @throws AssertionError when it does not hold
   */
  public static void check(boolean holds, String what) {
    if (!holds) {
      throw new AssertionError(what);
    }
  }
}
