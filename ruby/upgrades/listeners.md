# Scope listeners, resolve resource servers and hide internal fixtures

Existing subscriptions still work. Use `with_subscription` to release a
listener when a block exits and `ResourceServer.resolve` for request-specific
selection. Replace references to `Identity::EmailOtpService::DUMMY_ATTEMPT_ID`
with your own missing fixture ID. Use `Basic.parse` and
`AuthRequestRecord.restore` on complete inputs instead of calling private
helpers.
