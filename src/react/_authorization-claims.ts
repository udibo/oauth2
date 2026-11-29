import { type Context, createContext } from "react";

import type { UserInfoClaims } from "../client/mod.ts";

export const AuthorizationClaimsContext: Context<
  UserInfoClaims | null | undefined
> = createContext<UserInfoClaims | null | undefined>(undefined);

export interface UserInfoAnswer {
  identity: number;
  claims: UserInfoClaims | null;
}

const USERINFO_OWNED_CLAIMS = ["permissions", "roles", "org_roles"];

export function resolveAuthorizationClaims(
  idClaims: UserInfoClaims | null,
  userInfo: UserInfoClaims | null,
): UserInfoClaims | null {
  if (!userInfo) return idClaims;
  if (!idClaims) return userInfo;
  if (idClaims.sub !== undefined && userInfo.sub !== idClaims.sub) {
    return idClaims;
  }
  const claims: UserInfoClaims = { ...idClaims, ...userInfo };
  for (const name of USERINFO_OWNED_CLAIMS) {
    if (!(name in userInfo)) delete claims[name];
  }
  return claims;
}
