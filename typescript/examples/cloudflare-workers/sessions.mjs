// Copy this file into the Worker. Only bind the namespace to trusted code.
// Do not mount the object's fetch handler on a public route.
import { AsyncLocalStorage } from "node:async_hooks";
import { DirectClient, Secret } from "@udibo/oauth2/client";
import { sha256Hash, timingSafeEqualString } from "@udibo/oauth2/crypto";
import { InvalidGrantError } from "@udibo/oauth2/server";
import {
  DEFAULT_SESSION_MAX_AGE_MS,
  EncryptedCookieAuthRequestStorage,
  restoreSessionData,
  storedSessionData,
} from "@udibo/oauth2/hono/bff";

// One object per session, or per short-lived authorization state. Only the
// existence of pending state lives here. The browser still needs its sealed cookie.
export class SessionObject {
  constructor(ctx) {
    this.storage = ctx.storage;
  }

  async alarm() {
    await this.storage.deleteAll();
  }

  async fetch(request) {
    const { op, owner, data, expires, token } = await request.json();
    const result = await this.storage.transaction(async (tx) => {
      const row = await tx.get("record");
      const now = Date.now();
      if (op === "create") {
        if (row || !(expires > now)) return false;
        await tx.setAlarm(expires);
        await tx.put("record", { data, expires });
        return true;
      }
      // Neither a late alarm nor an abandoned exchange extends the session.
      if (!row) return null;
      if (row.expires <= now || (row.spending && row.until <= now)) {
        await tx.delete("record");
        await tx.deleteAlarm();
        return null;
      }
      const held = row.owner && row.until > now;
      const mine = held && row.owner === owner;
      switch (op) {
        case "read":
          return row.data;
        case "take":
        case "destroy":
          if (owner && !mine) return false;
          await tx.delete("record");
          await tx.deleteAlarm();
          return true;
        case "acquire":
          if (held) return false;
          row.owner = owner;
          row.until = now + 60_000;
          break;
        case "begin":
          if (
            !mine ||
            row.spending ||
            !row.data?.refreshToken ||
            !timingSafeEqualString(row.data.refreshToken, token)
          )
            return false;
          row.spending = true;
          break;
        case "update":
          if (owner ? !mine : held) return false;
          // This example requires rotation. Never make a spent token available again.
          if (
            row.spending &&
            data.refreshToken &&
            timingSafeEqualString(row.data.refreshToken, data.refreshToken)
          )
            return false;
          row.data = data;
          row.spending = false;
          break;
        case "refused":
          if (
            !mine ||
            !row.data?.refreshToken ||
            !timingSafeEqualString(row.data.refreshToken, token)
          )
            return false;
          await tx.delete("record");
          await tx.deleteAlarm();
          return true;
        case "release":
          if (!mine) return false;
          if (row.spending) {
            await tx.delete("record");
            await tx.deleteAlarm();
            return true;
          }
          delete row.owner;
          delete row.until;
          break;
        default:
          throw new Error("Unknown operation");
      }
      await tx.put("record", row);
      return true;
    });
    return Response.json(result);
  }
}

async function call(namespace, key, op, fields = {}) {
  const response = await namespace
    .getByName(await sha256Hash(key))
    .fetch("https://private.invalid/", {
      method: "POST",
      body: JSON.stringify({ op, ...fields }),
    });
  if (!response.ok) throw new Error("Session object unavailable");
  return response.json();
}

function requireWrite(ok) {
  if (!ok) throw new InvalidGrantError("Session or lease is no longer active");
}

// Keep the callback in the Worker. Pass only serializable values to the object.
const exchange = new AsyncLocalStorage();

// Pair this client with DurableSessions. A forgotten or lost lease must fail
// before sending anything to the provider.
export class SessionClient extends DirectClient {
  async exchangeRefreshToken(token, options) {
    const begin = exchange.getStore()?.begin;
    if (!begin) throw new InvalidGrantError("Refresh requires a lease");
    await begin(Secret.from(token).expose());
    return super.exchangeRefreshToken(token, options);
  }
}

/** @implements {import("@udibo/oauth2/hono/bff").SessionStore}
 * @implements {import("@udibo/oauth2/hono/bff").RefreshLockStore} */
export class DurableSessions {
  constructor(namespace, maxAgeMs = DEFAULT_SESSION_MAX_AGE_MS) {
    if (!Number.isSafeInteger(maxAgeMs) || maxAgeMs <= 0)
      throw new RangeError("Invalid lifetime");
    this.namespace = namespace;
    this.maxAgeMs = maxAgeMs;
  }

  async create(data) {
    const key = crypto.randomUUID() + crypto.randomUUID();
    const stored = storedSessionData(data);
    requireWrite(
      await call(this.namespace, "session:" + key, "create", {
        data: stored,
        expires: stored.createdAt + this.maxAgeMs,
      }),
    );
    return key;
  }

  async read(key) {
    if (!/^[a-f0-9-]{72}$/.test(key)) return null;
    const data = await call(this.namespace, "session:" + key, "read");
    return data ? restoreSessionData(data) : null;
  }

  async update(key, data) {
    requireWrite(
      await call(this.namespace, "session:" + key, "update", {
        owner: this.owner(key),
        data: storedSessionData(data),
      }),
    );
    return key;
  }

  owner(key) {
    const lock = exchange.getStore();
    return lock?.key === key ? lock.owner : undefined;
  }

  async destroy(key) {
    await call(this.namespace, "session:" + key, "destroy", {
      owner: this.owner(key),
    });
  }

  async withRefreshLock(key, refresh) {
    const owner = crypto.randomUUID();
    const send = (op, fields) =>
      call(this.namespace, "session:" + key, op, { owner, ...fields });
    const deadline = Date.now() + 65_000;
    for (let wait = 250; ; wait = Math.min(2500, wait * 2)) {
      const acquired = await send("acquire");
      if (acquired === null) throw new InvalidGrantError("Session has ended");
      if (acquired) break;
      if (Date.now() >= deadline) throw new Error("Refresh busy");
      await new Promise((resolve) => setTimeout(resolve, wait));
    }
    const lease = {
      update: async (data) => {
        requireWrite(await send("update", { data: storedSessionData(data) }));
        return key;
      },
      destroy: async (token) =>
        Boolean(await send("refused", { token: token.expose() })),
    };
    const begin = async (token) => requireWrite(await send("begin", { token }));
    try {
      return await exchange.run({ begin, key, owner }, () => refresh(lease));
    } finally {
      await send("release");
    }
  }
}

export class SingleUseRequests extends EncryptedCookieAuthRequestStorage {
  constructor(namespace, options) {
    super(options);
    this.namespace = namespace;
  }

  forRequest(context) {
    const cookie = super.forRequest(context);
    const claim = (state) => call(this.namespace, "state:" + state, "take");
    return {
      ...cookie,
      set: async (state, value) => {
        await cookie.set(state, value);
        requireWrite(
          await call(this.namespace, "state:" + state, "create", {
            expires: Date.now() + 600_000,
          }),
        );
      },
      take: async (state) => {
        const value = await cookie.take(state);
        return value && (await claim(state)) ? value : null;
      },
      delete: async (state) => {
        await cookie.delete(state);
        await claim(state);
      },
    };
  }
}
