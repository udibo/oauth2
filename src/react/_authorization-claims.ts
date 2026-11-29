import { type Context, createContext } from "react";

import type { UserInfoClaims } from "../client/mod.ts";

export const AuthorizationClaimsContext: Context<
  UserInfoClaims | null | undefined
> = createContext<UserInfoClaims | null | undefined>(undefined);

export interface LoadedUserInfo {
  client: unknown;
  identity: number;
  claims: UserInfoClaims;
}

export function resolveAuthorizationClaims(
  idClaims: UserInfoClaims | null,
  userInfo: UserInfoClaims | null,
): UserInfoClaims | null {
  if (!userInfo) return idClaims;
  if (!idClaims) return userInfo;
  if (idClaims.sub !== undefined && userInfo.sub !== idClaims.sub) {
    return idClaims;
  }
  return { ...idClaims, ...userInfo };
}
