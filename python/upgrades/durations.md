# Require duration values and time local rate limits with a monotonic clock

Use `datetime.timedelta` for transport, token, code and device durations. For
example, use `HttpLimits(timeout=timedelta(seconds=5),
max_response_bytes=65536)` and
`default_token_policy(access_token_lifetime=timedelta(seconds=900))` after
importing timedelta from datetime. Run `python codemods/durations.py
source.py` from python/ to preview literal edits. Inspect aliases, dynamic
calls, poll intervals and custom stores. Convert with `.total_seconds()` only
when the transport expects seconds. Protocol fields keep their units.

Convert `refresh_token_lifetime` and a configured
`refresh_token_max_lifetime` too. Use whole seconds for token lifetimes.
Keep `None` for an unset family cap. For
`poll_device_token`, pass `interval=timedelta(seconds=response.get("interval", 5))`.
Change device service `lifetime`, `interval`, the record's `interval` and
the `update_last_polled` interval to durations. Keep expiry instants as
datetimes.

The built-in memory limiter with the system clock now measures local
windows using monotonic time. Shared stores still use wall-clock reset
times. Never persist a process's monotonic reading.
