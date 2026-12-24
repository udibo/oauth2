package oauth2

import "time"

const SpecRequestTimeout = defaultRequestTimeout

func SpecJWKSFetchTimeout(r *JWKSTokenReader) time.Duration { return r.http.http.Timeout }
