# Run a local identity provider

Use the development command for interactive browser tests. For isolated
tests, the [in-process issuer](testing.md) needs no listening socket.

1. Install react/http and nyholm/psr7 as development dependencies.
2. Supply a fresh, high-entropy IDP_ADMIN_TOKEN through your process
   environment. Keep it out of command history. Use only test credentials.
3. Start the local server with `vendor/bin/udibo-oauth2 idp dev`.
   Its default address is 127.0.0.1 on port 9000. Keep the loopback binding.
4. Configure the application to use the issuer printed at startup. Match
   the callback URL exactly, including port and path. Use the config file
   option for repeatable application registrations.
5. Stop the process and remove its test credentials when finished.

The command is intended only for development. For a deployed application,
[connect to your provider](adopt-with-your-current-provider.md) or
[configure the server](host-an-authorization-server.md).
