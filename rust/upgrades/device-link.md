# Expose the complete device verification link

`DeviceAuthorizationResponse::verification_uri_complete` is now an
`Option<SecretString>`, because the link carries the user code. Call
`expose_secret()` on it only where you show the link or draw its QR code. The
JSON form is unchanged.
