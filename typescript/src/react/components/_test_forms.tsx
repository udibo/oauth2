/**
 * The drop-in forms the submit pages render, by component name.
 *
 * @module
 */

import type { ReactNode } from "react";

import { ChangePasswordForm } from "./change-password-form.tsx";
import { MfaChallengeForm } from "./mfa-challenge-form.tsx";
import { MfaEnrollmentForm } from "./mfa-enrollment-form.tsx";
import { RequestPasswordResetForm } from "./request-password-reset-form.tsx";
import { ResetPasswordForm } from "./reset-password-form.tsx";
import { SignInForm } from "./sign-in-form.tsx";
import { SignUpForm } from "./sign-up-form.tsx";
import type { AuthFormResult } from "./types.ts";

type Submit = () => void | Promise<AuthFormResult>;

const FORMS: Record<string, (onSubmit: Submit) => ReactNode> = {
  SignInForm: (onSubmit) => <SignInForm onSubmit={onSubmit} />,
  SignUpForm: (onSubmit) => <SignUpForm onSubmit={onSubmit} />,
  RequestPasswordResetForm: (onSubmit) => (
    <RequestPasswordResetForm onSubmit={onSubmit} />
  ),
  ResetPasswordForm: (onSubmit) => (
    <ResetPasswordForm token="t" onSubmit={onSubmit} />
  ),
  MfaChallengeForm: (onSubmit) => <MfaChallengeForm onSubmit={onSubmit} />,
  MfaEnrollmentForm: (onSubmit) => (
    <MfaEnrollmentForm
      data={{
        secret: "ABCDEF",
        otpauthUri: "otpauth://totp/Udibo:me?secret=ABCDEF",
        recoveryCodes: ["aaaa-bbbb"],
      }}
      onSubmit={onSubmit}
    />
  ),
  ChangePasswordForm: (onSubmit) => <ChangePasswordForm onSubmit={onSubmit} />,
};

/** Renders the drop-in form called `name`; throws when there is none. */
export function renderForm(name: string, onSubmit: Submit): ReactNode {
  const form = FORMS[name];
  if (!form) throw new Error(`no drop-in form named "${name}"`);
  return form(onSubmit);
}
