# Email links and codes

Use IdentityService with mail delivery, a trusted public base URL and
shared limits. Respond to requests with the same message whether an
account exists or not. Queue delivery privately. Never record the complete
message in access logs, tracing or exception reports.

## Sign-in links

Configure TokenFlowService and a delivery callback. Generate a browser
proof with SignInLinkBinding::create(). Keep its secret nonce in the
initiating session and pass its public binding to requestSignInLink
with the account email. Show a confirmation page on GET so link previews
do not consume credentials. On confirmation, pass the token, session nonce
and requireBinding set to true to consumeSignInLink. Continue only for
SignInLinkConsumed. A successful result is single use.

## Sign-in codes

Supply IdentityOtpOptions and codeDelivery. Call requestSignInCode and
verifySignInCode with the same address. Preserve leading zeroes and wrap
the entered string in Secret. Check the return type before proceeding to
MFA or session creation. Failed and expired attempts must end the flow.

Install the token-flows, otp and windows schemas. Use PdoTokenFlowStore,
PdoOtpStore and PdoWindowStore. Reuse the same OTP store for password
reset cleanup. Configure a shared mailLimiter to retain address-based
budgets between requests.
