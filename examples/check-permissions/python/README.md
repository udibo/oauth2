# Check permissions in Python

Ada wants to edit or delete “Field notes” (`post-42`) at Northwind Press
(`org-2`). The app checks both permissions in the organization that owns
the post. This example checks access without changing the post.

With Python 3.11 or later, install the pinned packages from PyPI once in
this directory.

```sh
python3 -m venv .venv
.venv/bin/python -I -m pip install -r requirements.txt
```

Run offline from the same directory.

```sh
.venv/bin/python -I main.py
```

On Windows, use `py` to create the environment and `.venv\Scripts\python.exe`
to install and run.

```text
post-42 write: allowed
post-42 delete: denied
post-42 check: temporarily unavailable
```

The Python client builds a real permission check. `FixtureTransport`
checks the request and returns the responses in `cases.json` without opening
a connection. The source checkout shares this file with the other examples
one directory up. The program exits with an error if a request or outcome
differs from the cases.

The first response allows writing and denies deleting. The next check
receives HTTP 503. The app must hold the operation until it can get a
decision. In your backend, load the post from trusted storage and pass
your tenant's check endpoint, the caller's access token and an
`AiohttpTransport` to `check_post`.
