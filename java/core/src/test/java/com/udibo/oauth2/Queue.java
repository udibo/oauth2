package com.udibo.oauth2;

import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;

/** Answers each request with the next queued response. */
final class Queue implements HttpTransport {
  final Deque<HttpResponse> responses = new ArrayDeque<>();
  final List<HttpRequest> sent = new ArrayList<>();

  Queue then(int status, String body, String... headers) {
    HttpHeaders.Builder h = HttpHeaders.builder().add("Content-Type", "application/json");
    for (int i = 0; i < headers.length; i += 2) {
      h.add(headers[i], headers[i + 1]);
    }
    responses.add(HttpResponse.of(status, h.build(), body));
    return this;
  }

  @Override
  public HttpResponse send(HttpRequest request, HttpLimits limits) {
    sent.add(request);
    return responses.remove();
  }
}
