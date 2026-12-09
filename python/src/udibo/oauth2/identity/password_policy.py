"""Password length rules and custom validators, such as a breached-password check."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import TypeAlias

from udibo.oauth2.identity.errors import IdentityError, IdentityErrorCode
from udibo.oauth2.text import utf16_length

__all__ = [
    "PasswordPolicy",
    "PasswordPolicyResult",
    "PasswordValidator",
    "assert_password_policy",
    "check_password_policy",
]

PasswordValidator: TypeAlias = Callable[[str], str | None | Awaitable[str | None]]
"""Returns an issue to show the user, or ``None`` when the password passes: plain or coroutine."""


@dataclass(frozen=True, slots=True, kw_only=True)
class PasswordPolicy:
    """What a new password must meet.

    Lengths count UTF-16 code units, as the TypeScript package does, so every
    language accepts the same passwords.

    Attributes:
        min_length: The shortest password allowed.
        max_length: The longest password allowed.
        validators: Run in order after the length checks; each issue is collected.

    """

    min_length: int = 8
    max_length: int = 256
    validators: Sequence[PasswordValidator] = ()

    def __post_init__(self) -> None:
        """Check the lengths and keep the validators as a tuple.

        Raises:
            TypeError: When a length is not an ``int`` or a validator is not callable.
            ValueError: When a length is negative.

        """
        for name in ("min_length", "max_length"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError(f"{name} must be an int")
            if value < 0:
                raise ValueError(f"{name} must not be negative")
        if isinstance(self.validators, str) or not isinstance(self.validators, Sequence):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError("validators must be a sequence of functions")
        validators = tuple(self.validators)
        if not all(callable(validator) for validator in validators):
            raise TypeError("each validator must be a function")
        object.__setattr__(self, "validators", validators)


@dataclass(frozen=True, slots=True, kw_only=True)
class PasswordPolicyResult:
    """The outcome of :func:`check_password_policy`.

    Attributes:
        ok: Whether the password meets the policy.
        issues: What to tell the user, in order; empty when ``ok``.

    """

    ok: bool
    issues: tuple[str, ...] = ()


_DEFAULT_POLICY = PasswordPolicy()
_UNNAMED_ISSUE = "Password did not pass validation."


async def check_password_policy(
    password: str, policy: PasswordPolicy | None = None
) -> PasswordPolicyResult:
    """Check ``password`` against ``policy`` (8 to 256 code units by default).

    A value that is not a ``str`` fails without running the validators. A
    validator's exception propagates; :func:`assert_password_policy` turns it
    into ``weak_password``. A validator returning a truthy value that is not a
    ``str`` still fails the password, with a generic issue.
    """
    if not isinstance(password, str):  # pyright: ignore[reportUnnecessaryIsInstance]
        return PasswordPolicyResult(ok=False, issues=("Password must be a string.",))
    chosen = _DEFAULT_POLICY if policy is None else policy
    length = utf16_length(password)
    issues: list[str] = []
    if length < chosen.min_length:
        issues.append(f"Password must be at least {chosen.min_length} characters.")
    if length > chosen.max_length:
        issues.append(f"Password must be at most {chosen.max_length} characters.")
    for validate in chosen.validators:
        issue = validate(password)
        if inspect.isawaitable(issue):
            issue = await issue
        if issue:
            issues.append(issue if isinstance(issue, str) else _UNNAMED_ISSUE)  # pyright: ignore[reportUnnecessaryIsInstance]
    return PasswordPolicyResult(ok=not issues, issues=tuple(issues))


async def assert_password_policy(password: str, policy: PasswordPolicy | None = None) -> None:
    """Raise unless ``password`` meets ``policy``.

    Raises:
        IdentityError: ``weak_password`` naming every issue, or when a validator
            raised; an :class:`IdentityError` a validator raised propagates as it is.

    """
    try:
        result = await check_password_policy(password, policy)
    except IdentityError:
        raise
    except Exception as error:
        raise IdentityError(
            IdentityErrorCode.WEAK_PASSWORD, "Password could not be validated."
        ) from error
    if not result.ok:
        raise IdentityError(IdentityErrorCode.WEAK_PASSWORD, " ".join(result.issues))
