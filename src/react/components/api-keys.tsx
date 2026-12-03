/**
 * {@link ApiKeys} — a default, accessible, unstyled screen for a person's or
 * organization's API keys: the list with "Revoke" on each live key, a form to
 * create one, and the new key shown once after it is created. The keys come
 * in as data and each action goes out through a callback; the component never
 * loads, creates or revokes anything itself.
 *
 * @module
 */

import {
  type FormEvent,
  type ReactNode,
  useEffect,
  useId,
  useRef,
  useState,
} from "react";

import type {
  AccountActionHandler,
  AccountActionResult,
  BaseClassNames,
} from "./types.ts";
import {
  AccountActionError,
  ActionForm,
  formatAccountDate,
  useAccountAction,
  useFocusAfterRemoval,
} from "./account-internal.tsx";
import { combineClassNames } from "./internal.tsx";

/** One API key, as {@link ApiKeys} renders it. Never carries the secret. */
export interface ApiKeyItem {
  /** The key's public id. It is handed back to `onRevoke` and written into the page. */
  id: string;
  /** The name the key was created with. */
  name: string;
  /** The permissions the key was created with. */
  permissions: readonly string[];
  /** When the key was created. */
  createdAt?: Date;
  /** When the key stops working. */
  expiresAt?: Date;
  /** When the key was last used, or `null` when it never has been. */
  lastUsedAt?: Date | null;
  /** When the key was revoked, or `null` while it is live. */
  revokedAt?: Date | null;
}

/** A permission the create form offers as a checkbox. */
export interface ApiKeyPermissionOption {
  /** The permission key a new key carries, such as `"reports:read"`. */
  key: string;
  /** The checkbox text. Defaults to `key`. */
  label?: string;
}

/** What the create form collected. */
export interface ApiKeyCreateInput {
  /** The name the person gave the key. */
  name: string;
  /** The permission keys the person chose, at least one. */
  permissions: string[];
  /** How many days the key lives. */
  expiresInDays: number;
}

/**
 * What an {@link ApiKeyCreateHandler} returns: the whole new key on success,
 * which the component shows once, or an `error` and per-field messages.
 */
export interface ApiKeyCreateResult extends AccountActionResult {
  /** The whole new key, returned by your server only in the create response. */
  key?: string;
  /** Messages for the `name`, `permissions` or `expiresInDays` field. */
  fieldErrors?: Partial<Record<keyof ApiKeyCreateInput, string>>;
}

/**
 * The app-provided function that creates a key. Resolve to the
 * {@link ApiKeyCreateResult} carrying the new key; a thrown error is shown in
 * the error summary using its message.
 */
export type ApiKeyCreateHandler = (
  input: ApiKeyCreateInput,
) => Promise<ApiKeyCreateResult | void> | ApiKeyCreateResult | void;

/**
 * Per-slot class hooks for {@link ApiKeys}: the shared {@link BaseClassNames}
 * `root` plus the screen's own slots. Each element also carries the stable
 * `data-oauth2-*` attribute named here.
 */
export interface ApiKeysClassNames extends BaseClassNames {
  /** The `<ul>` of keys (`data-oauth2-api-key-items`). */
  list?: string;
  /**
   * Each `<li>` (`data-oauth2-api-key`, whose value is the key id; a revoked
   * or expired key also carries `data-oauth2-api-key-inactive`).
   */
  item?: string;
  /** Each key's name (`data-oauth2-api-key-name`). */
  name?: string;
  /** Each key's status and dates (`data-oauth2-api-key-meta`). */
  meta?: string;
  /** Each key's permissions (`data-oauth2-api-key-permissions`). */
  permissions?: string;
  /** Each "Revoke" button (`data-oauth2-revoke-api-key`). */
  revoke?: string;
  /** The create `<form>` (`data-oauth2-create-api-key`). */
  form?: string;
  /** Each field wrapper in the create form (`data-oauth2-field`). */
  field?: string;
  /** Each field's message (`data-oauth2-field-error`). */
  fieldError?: string;
  /** The create button (`data-oauth2-submit`). */
  submit?: string;
  /** The new key panel (`data-oauth2-api-key-secret`). */
  secret?: string;
  /** The error summary shown after a failed action (`data-oauth2-error-summary`). */
  errorSummary?: string;
  /** The text shown when there are no keys (`data-oauth2-empty`). */
  empty?: string;
}

/** Visible text overrides for {@link ApiKeys}. */
export interface ApiKeysLabels {
  /** Shown when `apiKeys` is empty. Default: `"No API keys yet."`. */
  empty?: string;
  /** Prefix of the creation time. Default: `"Created"`. */
  created?: string;
  /** Prefix of the expiry time. Default: `"Expires"`. */
  expires?: string;
  /** Prefix of the last-used time. Default: `"Last used"`. */
  lastUsed?: string;
  /** Shown for a key that was never used. Default: `"Never used"`. */
  neverUsed?: string;
  /** Status of a revoked key. Default: `"Revoked"`. */
  revoked?: string;
  /** Status of an expired key. Default: `"Expired"`. */
  expired?: string;
  /**
   * Per-key button text. Default: `"Revoke"`. Its accessible name adds the
   * key's name, such as "Revoke CI deploy".
   */
  revoke?: string;
  /** Per-key button text while pending. Default: `"Revoking…"`. */
  revoking?: string;
  /** The name field's label. Default: `"Name"`. */
  name?: string;
  /** The permissions group's legend. Default: `"Permissions"`. */
  permissions?: string;
  /** The lifetime field's label. Default: `"Expires after"`. */
  lifetime?: string;
  /** One lifetime option's text. Default: `` `${days} days` ``. */
  lifetimeOption?: (days: number) => string;
  /** The create button. Default: `"Create key"`. */
  create?: string;
  /** The create button while pending. Default: `"Creating…"`. */
  creating?: string;
  /**
   * The message above a new key. Default: `"Copy this key now. You won't be
   * able to see it again."`.
   */
  secretNotice?: string;
  /** The new key field's label. Default: `"New API key"`. */
  secretLabel?: string;
  /** The button that hides the new key. Default: `"Done"`. */
  dismissSecret?: string;
  /** Shown when no name was given. Default: `"Enter a name for the key."`. */
  nameRequired?: string;
  /** Shown when no permission was chosen. Default: `"Choose at least one permission."`. */
  permissionsRequired?: string;
}

/** Props for {@link ApiKeys}. */
export interface ApiKeysProps {
  /** The keys to list, in the order to list them; revoked and expired ones show their status. */
  apiKeys: readonly ApiKeyItem[];
  /**
   * The permissions the create form offers. Pass only what the person holds
   * in the key's context: your server refuses anything else. The form shows
   * only when this is non-empty and `onCreate` is passed.
   */
  permissions?: readonly ApiKeyPermissionOption[];
  /**
   * Creates a key. Your server should require a recent sign-in; Udibo's
   * routes answer `step_up_required` otherwise, which you can turn into a
   * `prompt=login` redirect.
   */
  onCreate?: ApiKeyCreateHandler;
  /** Revokes one live key. Omit it, with `onCreate`, for a read-only list. */
  onRevoke?: AccountActionHandler<ApiKeyItem>;
  /**
   * A key your server just created, to show once on a server-rendered page
   * that handled a no-JavaScript post. Never pass a key on any later render.
   */
  createdKey?: string;
  /** The lifetimes, in days, the create form offers. Default: `[30, 90, 365]`. */
  lifetimeOptions?: readonly number[];
  /** The lifetime selected at first. Default: `90`, or the first option when 90 is not offered. */
  defaultLifetimeDays?: number;
  /**
   * The time a key's expiry is compared with. Default: the current time.
   * Pass your loader's time on a server-rendered page so hydration matches.
   */
  now?: Date;
  /**
   * Formats the dates. Defaults to the runtime's locale and time zone; pass a
   * formatter with a fixed locale and `timeZone` on a server-rendered page so
   * hydration matches.
   */
  formatDate?: (date: Date) => string;
  /**
   * `action` for every `<form>`. Set it on a server-rendered page so the
   * forms still post when JavaScript never arrives: "Revoke" posts
   * `intent=revoke-api-key` and `keyId`, and the create form posts
   * `intent=create-api-key`, `name`, one `permissions` per checked box and
   * `expiresInDays`. Once React is running, the callbacks handle the submit.
   * A native post cannot carry a CSRF header, so check `Origin` or
   * `Sec-Fetch-Site` on the route that receives it.
   */
  action?: string;
  /** Class for the root wrapper (merged with `classNames.root`). */
  className?: string;
  /** Per-slot class hooks for theming. See {@link ApiKeysClassNames}. */
  classNames?: ApiKeysClassNames;
  /** Text overrides. */
  labels?: ApiKeysLabels;
}

const CREATE_KEY = "\u0000create-api-key";
const DEFAULT_LIFETIMES = [30, 90, 365] as const;

function statusOf(
  apiKey: ApiKeyItem,
  now: Date,
): "revoked" | "expired" | "active" {
  if (apiKey.revokedAt) return "revoked";
  if (apiKey.expiresAt && apiKey.expiresAt.getTime() <= now.getTime())
    return "expired";
  return "active";
}

/**
 * A ready-to-use API key screen. Pass the keys your loader read and the
 * permissions the person may grant, and wire `onCreate` / `onRevoke` to your
 * server; after an action succeeds, pass the updated `apiKeys` so the list
 * follows. A created key is shown once, in a panel that takes focus, until the
 * person chooses "Done".
 *
 * @example
 * ```tsx
 * import { ApiKeys, type ApiKeyItem } from "@udibo/oauth2/react/components";
 *
 * function Keys(props: { apiKeys: ApiKeyItem[] }) {
 *   return (
 *     <ApiKeys
 *       apiKeys={props.apiKeys}
 *       permissions={[{ key: "reports:read", label: "Read reports" }]}
 *       onCreate={async (input) => {
 *         const response = await fetch("/account/api-keys", {
 *           method: "POST",
 *           headers: { "content-type": "application/json" },
 *           body: JSON.stringify(input),
 *         });
 *         if (!response.ok) return { error: "Couldn't create the key." };
 *         const { key } = (await response.json()) as { key: string };
 *         return { key };
 *       }}
 *       onRevoke={async (apiKey) => {
 *         const response = await fetch(`/account/api-keys/${apiKey.id}`, {
 *           method: "DELETE",
 *         });
 *         if (!response.ok) return { error: "Couldn't revoke that key." };
 *       }}
 *     />
 *   );
 * }
 * ```
 */
export function ApiKeys(props: ApiKeysProps): ReactNode {
  const {
    apiKeys,
    permissions = [],
    onCreate,
    onRevoke,
    createdKey,
    lifetimeOptions = DEFAULT_LIFETIMES,
    defaultLifetimeDays,
    now = new Date(),
    formatDate = formatAccountDate,
    action,
    className,
    classNames,
    labels,
  } = props;
  const runner = useAccountAction();
  const rootRef = useFocusAfterRemoval(runner, apiKeys);
  const formId = useId();
  const initialLifetime =
    defaultLifetimeDays !== undefined &&
    lifetimeOptions.includes(defaultLifetimeDays)
      ? defaultLifetimeDays
      : lifetimeOptions.includes(90)
        ? 90
        : (lifetimeOptions[0] ?? 90);
  const [name, setName] = useState("");
  const [chosen, setChosen] = useState<ReadonlySet<string>>(new Set());
  const [chosenLifetime, setLifetime] = useState(initialLifetime);
  const lifetime = lifetimeOptions.includes(chosenLifetime)
    ? chosenLifetime
    : initialLifetime;
  const [fieldErrors, setFieldErrors] = useState<
    ApiKeyCreateResult["fieldErrors"]
  >({});
  const [secret, setSecret] = useState<string | null>(createdKey ?? null);
  const [errorRound, setErrorRound] = useState(0);
  const secretRef = useRef<HTMLDivElement>(null);
  const formRef = useRef<HTMLFormElement>(null);
  const dismissedRef = useRef(false);

  useEffect(() => {
    if (createdKey) setSecret(createdKey);
  }, [createdKey]);

  useEffect(() => {
    if (secret) {
      secretRef.current?.focus();
    } else if (dismissedRef.current) {
      dismissedRef.current = false;
      rootRef.current?.focus({ preventScroll: true });
    }
  }, [secret, rootRef]);

  useEffect(() => {
    if (errorRound === 0) return;
    formRef.current
      ?.querySelector<HTMLElement>(
        "input[aria-invalid='true'], select[aria-invalid='true']",
      )
      ?.focus();
  }, [errorRound]);

  const showFieldErrors = (errors: ApiKeyCreateResult["fieldErrors"]): void => {
    setFieldErrors(errors);
    if (errors && Object.keys(errors).length > 0) {
      setErrorRound((round) => round + 1);
    }
  };

  const revoke = async (apiKey: ApiKeyItem): Promise<void> => {
    if (!onRevoke || statusOf(apiKey, now) !== "active") return;
    await runner.run(apiKey.id, () => onRevoke(apiKey));
  };

  const create = async (event: FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    if (!onCreate) return;
    const trimmed = name.trim();
    const missing: NonNullable<ApiKeyCreateResult["fieldErrors"]> = {};
    if (!trimmed)
      missing.name = labels?.nameRequired ?? "Enter a name for the key.";
    if (chosen.size === 0) {
      missing.permissions =
        labels?.permissionsRequired ?? "Choose at least one permission.";
    }
    showFieldErrors(missing);
    if (Object.keys(missing).length > 0) return;
    await runner.run(CREATE_KEY, async () => {
      const result = await onCreate({
        name: trimmed,
        permissions: permissions
          .map((option) => option.key)
          .filter((key) => chosen.has(key)),
        expiresInDays: lifetime,
      });
      if (result?.fieldErrors) showFieldErrors(result.fieldErrors);
      if (result?.key) {
        setSecret(result.key);
        setName("");
        setChosen(new Set());
      }
      return result?.error ? { error: result.error } : undefined;
    });
  };

  const toggle = (key: string, checked: boolean): void => {
    setChosen((current) => {
      const next = new Set(current);
      if (checked) next.add(key);
      else next.delete(key);
      return next;
    });
  };

  const showForm = permissions.length > 0 && onCreate !== undefined;
  const creating = runner.pendingKey === CREATE_KEY;
  const busy = runner.pendingKey !== null;
  const errorId = (field: string): string => `${formId}-${field}-error`;
  const describedBy = (
    field: keyof ApiKeyCreateInput,
  ): { "aria-describedby"?: string; "aria-invalid"?: true } =>
    fieldErrors?.[field]
      ? { "aria-describedby": errorId(field), "aria-invalid": true }
      : {};

  const fieldError = (field: keyof ApiKeyCreateInput): ReactNode =>
    fieldErrors?.[field] ? (
      <span
        id={errorId(field)}
        data-oauth2-field-error=""
        className={classNames?.fieldError}
      >
        {fieldErrors[field]}
      </span>
    ) : null;

  return (
    <div
      ref={rootRef}
      tabIndex={-1}
      data-oauth2-api-keys=""
      className={combineClassNames(className, classNames?.root)}
    >
      <AccountActionError
        error={runner.error}
        className={classNames?.errorSummary}
      />
      {secret ? (
        <div
          ref={secretRef}
          tabIndex={-1}
          data-oauth2-api-key-secret=""
          className={classNames?.secret}
        >
          <p data-oauth2-api-key-secret-notice="">
            {labels?.secretNotice ??
              "Copy this key now. You won't be able to see it again."}
          </p>
          <label htmlFor={`${formId}-secret`}>
            {labels?.secretLabel ?? "New API key"}
          </label>
          <input
            id={`${formId}-secret`}
            type="text"
            readOnly
            value={secret}
            spellCheck={false}
            autoComplete="off"
            onFocus={(event) => event.currentTarget.select()}
          />
          <button
            type="button"
            data-oauth2-dismiss-api-key-secret=""
            onClick={() => {
              dismissedRef.current = true;
              setSecret(null);
            }}
          >
            {labels?.dismissSecret ?? "Done"}
          </button>
        </div>
      ) : null}
      {apiKeys.length === 0 ? (
        <p data-oauth2-empty="" className={classNames?.empty}>
          {labels?.empty ?? "No API keys yet."}
        </p>
      ) : (
        <ul data-oauth2-api-key-items="" className={classNames?.list}>
          {apiKeys.map((apiKey) => {
            const status = statusOf(apiKey, now);
            const meta = [
              status === "revoked"
                ? (labels?.revoked ?? "Revoked")
                : status === "expired"
                  ? (labels?.expired ?? "Expired")
                  : null,
              apiKey.createdAt
                ? `${labels?.created ?? "Created"} ${formatDate(apiKey.createdAt)}`
                : null,
              apiKey.expiresAt && status === "active"
                ? `${labels?.expires ?? "Expires"} ${formatDate(apiKey.expiresAt)}`
                : null,
              apiKey.lastUsedAt
                ? `${labels?.lastUsed ?? "Last used"} ${formatDate(apiKey.lastUsedAt)}`
                : apiKey.lastUsedAt === null
                  ? (labels?.neverUsed ?? "Never used")
                  : null,
            ].filter((part): part is string => part !== null);
            return (
              <li
                key={apiKey.id}
                data-oauth2-api-key={apiKey.id}
                {...(status === "active"
                  ? {}
                  : { "data-oauth2-api-key-inactive": status })}
                className={classNames?.item}
              >
                <span data-oauth2-api-key-name="" className={classNames?.name}>
                  {apiKey.name}
                </span>
                {meta.length > 0 ? (
                  <span
                    data-oauth2-api-key-meta=""
                    className={classNames?.meta}
                  >
                    {meta.join(" · ")}
                  </span>
                ) : null}
                <span
                  data-oauth2-api-key-permissions=""
                  className={classNames?.permissions}
                >
                  {apiKey.permissions.join(", ")}
                </span>
                {onRevoke && status === "active" ? (
                  <ActionForm
                    fields={{ intent: "revoke-api-key", keyId: apiKey.id }}
                    action={action}
                    onActivate={() => {
                      void revoke(apiKey);
                    }}
                    pending={runner.pendingKey === apiKey.id}
                    label={labels?.revoke ?? "Revoke"}
                    pendingLabel={labels?.revoking ?? "Revoking…"}
                    accessibleName={apiKey.name}
                    dataAttribute="data-oauth2-revoke-api-key"
                    dataValue={apiKey.id}
                    className={classNames?.revoke}
                  />
                ) : null}
              </li>
            );
          })}
        </ul>
      )}
      {showForm ? (
        <form
          ref={formRef}
          action={action}
          method="post"
          noValidate
          onSubmit={(event) => {
            void create(event);
          }}
          data-oauth2-create-api-key=""
          className={classNames?.form}
        >
          <input type="hidden" name="intent" value="create-api-key" />
          <div data-oauth2-field="name" className={classNames?.field}>
            <label htmlFor={`${formId}-name`}>{labels?.name ?? "Name"}</label>
            <input
              id={`${formId}-name`}
              name="name"
              type="text"
              required
              maxLength={100}
              autoComplete="off"
              value={name}
              onChange={(event) => setName(event.currentTarget.value)}
              {...describedBy("name")}
            />
            {fieldError("name")}
          </div>
          <fieldset
            data-oauth2-field="permissions"
            className={classNames?.field}
            {...(fieldErrors?.permissions
              ? { "aria-describedby": errorId("permissions") }
              : {})}
          >
            <legend>{labels?.permissions ?? "Permissions"}</legend>
            {permissions.map((option) => (
              <label key={option.key}>
                <input
                  type="checkbox"
                  name="permissions"
                  value={option.key}
                  checked={chosen.has(option.key)}
                  {...describedBy("permissions")}
                  onChange={(event) =>
                    toggle(option.key, event.currentTarget.checked)
                  }
                />
                {option.label ?? option.key}
              </label>
            ))}
            {fieldError("permissions")}
          </fieldset>
          <div data-oauth2-field="expiresInDays" className={classNames?.field}>
            <label htmlFor={`${formId}-lifetime`}>
              {labels?.lifetime ?? "Expires after"}
            </label>
            <select
              id={`${formId}-lifetime`}
              name="expiresInDays"
              value={lifetime}
              onChange={(event) =>
                setLifetime(Number(event.currentTarget.value))
              }
              {...describedBy("expiresInDays")}
            >
              {lifetimeOptions.map((days) => (
                <option key={days} value={days}>
                  {labels?.lifetimeOption?.(days) ?? `${days} days`}
                </option>
              ))}
            </select>
            {fieldError("expiresInDays")}
          </div>
          <button
            type="submit"
            aria-disabled={busy ? true : undefined}
            onClick={busy ? (event) => event.preventDefault() : undefined}
            data-oauth2-submit=""
            className={classNames?.submit}
          >
            {creating
              ? (labels?.creating ?? "Creating…")
              : (labels?.create ?? "Create key")}
          </button>
        </form>
      ) : null}
    </div>
  );
}
