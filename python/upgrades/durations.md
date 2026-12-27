# Require duration values and time local rate limits with a monotonic clock

Use `datetime.timedelta` for transport, token, code and device durations. For
example, use `HttpLimits(timeout=timedelta(seconds=5),
max_response_bytes=65536)` and
`default_token_policy(access_token_lifetime=timedelta(seconds=900))` after
importing timedelta from datetime. Run `python codemods/durations.py
source.py` from python/ to preview literal edits. Inspect aliases, dynamic
calls, poll intervals and custom stores. Convert with `.total_seconds()` only
when the transport expects seconds. Protocol fields keep their units.
