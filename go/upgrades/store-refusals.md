# Classify only direct store errors as exchange refusals

In both authorization and device code exchange stores, return an intentional
local refusal directly or use `Refused`. Change `return zero,
fmt.Errorf("adapter: %w", local)` to `return zero, local` for that case. A
wrapped error now signals an operational failure and the caller receives
`server_error`. A failed attempt before commit can be retried. A committed
write stays committed. Check both outcomes with the contract kit before
deployment.
