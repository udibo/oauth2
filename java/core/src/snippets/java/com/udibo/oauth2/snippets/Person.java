package com.udibo.oauth2.snippets;

import com.udibo.oauth2.User;

/** The application's user type in the samples. */
record Person(String id) implements User {}
