import type { CreateJwtCallback } from "@sphereon/did-auth-siop";
import { agent } from "../veramo/setup.js";
import { signJWT } from "../common/signJWT.js";
import type { JWTHeader } from "did-jwt";

export const createJwtCallback = (): CreateJwtCallback => {
  return async (_issuer, jwt) => {
    const identifier = await agent.didManagerGetByAlias({ alias: "my-jwk" });

    return signJWT({
      identifier,
      payload: jwt.payload,
      header: jwt.header as JWTHeader,
    });
  };
};
