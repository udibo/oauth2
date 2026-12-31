# Check permissions in Go

Can Ada edit or delete “Field notes” (`post-42`)? The post belongs to
Northwind Press (`org-2`). The app checks `posts:write` and `posts:delete`
in that organization using the post's stored organization ID.

Use Go 1.26 or later. In this directory, download the modules pinned in
`go.mod` and verified by `go.sum` once, then run offline.

```sh
GOWORK=off go mod download
GOWORK=off GOPROXY=off go run -mod=readonly .
```

```text
post-42 write: allowed
post-42 delete: denied
post-42 check: temporarily unavailable
```

The first request returns two decisions. A second request gets HTTP 503.
Do not perform either operation until a new check succeeds. The program
returns an error for unexpected failures, including incomplete answers.

`main.go` calls the public Go module. The HTTP transport in `fixture.go`
checks each request against `cases.json` and returns the local response.
The program compares its output with the same test cases. It needs no
account, real token or running server.
