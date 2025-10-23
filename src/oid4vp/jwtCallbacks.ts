import type {
  CreateJwtCallback,
  VerifyJwtCallback,
} from "@sphereon/did-auth-siop";
import { agent } from "../veramo/setup.js";
import { signJWT } from "../common/signJWT.js";
import { verifyJWT, type JWTHeader } from "did-jwt";
import { veramoResolver } from "./veramoResolver.js";

export const createJwtCallback: CreateJwtCallback = async (_issuer, jwt) => {
  const identifier = await agent.didManagerGetByAlias({ alias: "my-jwk" });

  return signJWT({
    identifier,
    payload: jwt.payload,
    header: jwt.header as JWTHeader,
  });
};

export const verifyJwtCallback: VerifyJwtCallback = async (_verifier, jwt) => {
  try {
    await verifyJWT(jwt.raw, { resolver: veramoResolver(agent) });
    return true;
  } catch (error) {
    console.error("JWT verification failed:", error);
    return false;
  }
};
