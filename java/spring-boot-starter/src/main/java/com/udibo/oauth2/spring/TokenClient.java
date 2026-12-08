package com.udibo.oauth2.spring;

import com.udibo.oauth2.Client;

/**
 * The client a token names, when the application supplies no client projection of its own: only its
 * id, with every other {@link Client} method at its refusing default.
 *
 * @param id the client id
 */
public record TokenClient(String id) implements Client {}
