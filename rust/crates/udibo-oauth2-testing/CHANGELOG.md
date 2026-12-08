# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.2](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.1.1...udibo-oauth2-testing-v0.1.2) - 2026-12-08

### Fixed

- harden BFF proxy paths, bound max_age=0 and limit passkey ceremonies ([#806](https://github.com/udibo/oauth2/pull/806))

## [0.1.1](https://github.com/udibo/oauth2/compare/udibo-oauth2-testing-v0.1.0...udibo-oauth2-testing-v0.1.1) - 2026-12-08

### Fixed

- refuse dot segments in BFF proxy paths and evict the oldest pending sign-in ([#797](https://github.com/udibo/oauth2/pull/797))
