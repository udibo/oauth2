"""Validate elapsed times before a service can issue credentials."""

from datetime import timedelta


def check_duration(name: str, value: object) -> None:
    """Require explicit whole-second durations on protocol settings."""
    if not isinstance(value, timedelta):
        raise TypeError(f"{name} must be a timedelta, e.g. timedelta(seconds=5)")
    if value.microseconds:
        raise ValueError(f"{name} must use whole seconds")
