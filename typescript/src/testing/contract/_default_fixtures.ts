import type { Client } from "../../models/client.ts";
import type { MemoryUserShape } from "../services.ts";

export const defaultMakeUser = <U extends MemoryUserShape>(seq: number): U =>
  ({ id: `u${seq}`, username: `user${seq}` }) as U;

export const defaultMakeClient = <C extends Client>(seq: number): C =>
  ({
    id: `client-${seq}`,
    grants: ["authorization_code", "refresh_token"],
  }) as C;
