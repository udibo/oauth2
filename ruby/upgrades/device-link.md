# Expose the complete device verification link

`device_authorize` now returns `"verification_uri_complete"` as a
`Udibo::OAuth2::Secret`, like the two codes, because the link carries the user
code. Call `expose` on it only where you show the link or draw its QR code.
