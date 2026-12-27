# Await stale key refresh and recheck the hard deadline

The initiating read now waits for a stale key refresh. Keep the same `await
reader.getToken(raw)` call. Include the fetch in the request timeout budget
and test the hard expiry boundary with your clock. Other readers can still use
eligible cached keys.
