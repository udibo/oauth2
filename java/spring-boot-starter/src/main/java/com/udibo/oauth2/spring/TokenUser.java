package com.udibo.oauth2.spring;

import com.udibo.oauth2.User;

/**
 * The user a token names (its {@code sub}), when the application supplies no user projection of its
 * own.
 *
 * @param id the user id
 */
public record TokenUser(String id) implements User {}
