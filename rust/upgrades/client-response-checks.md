# Match the issuer and token type your provider sends

A `DirectClient` built with `with_endpoints` now refuses a callback whose `iss` is not
exactly the issuer given in `with_expected_issuer`, before it redeems the code. Set that value
to the `issuer` in your provider's discovery document, including any path or
trailing slash. A callback without `iss` is still accepted.

A token response whose `token_type` is neither `Bearer` nor `DPoP`, in any
letter case, is refused. A response without the member is still read as
`Bearer`. Check test fixtures for both values.
