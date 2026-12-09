package com.udibo.oauth2;

import java.util.concurrent.Callable;
import org.jspecify.annotations.Nullable;

/**
 * Runs a service call whose refusal must not show through: an endpoint that answers a fixed error
 * whatever the service said.
 */
final class FixedAnswer {
  /**
   * What the call answered.
   *
   * @param value the value, or {@code null}
   * @param <T> the value type
   */
  record Answer<T>(@Nullable T value) {}

  private FixedAnswer() {}

  /**
   * Runs {@code call}. A local {@link OAuth2Exception} below 500 is a refusal and gives {@code
   * null}; a {@code server_error} propagates as it is; anything else becomes an unexposed {@code
   * server_error} whose cause is kept for logs. An {@link InterruptedException} propagates.
   *
   * @param call the service call
   * @param <T> the value type
   * @return the answer, or {@code null} when the service refused
   * @throws InterruptedException when the thread is interrupted
   */
  static <T> @Nullable Answer<T> run(Callable<? extends @Nullable T> call)
      throws InterruptedException {
    try {
      return new Answer<>(call.call());
    } catch (InterruptedException e) {
      throw e;
    } catch (OAuth2Exception e) {
      if (e.code().status() < 500) {
        return null;
      }
      if (e.code() == ErrorCode.Standard.SERVER_ERROR) {
        throw e;
      }
      throw unexpected(e);
    } catch (Exception e) {
      throw unexpected(e);
    }
  }

  private static OAuth2Exception unexpected(Exception cause) {
    return OAuth2Exception.builder(ErrorCode.Standard.SERVER_ERROR)
        .description("unexpected error")
        .cause(cause)
        .build();
  }
}
