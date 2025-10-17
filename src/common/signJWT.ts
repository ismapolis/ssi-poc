import type { IIdentifier } from "@veramo/core";
import * as jwt from "did-jwt";
import { agent } from "../veramo/setup.js";

const getSigner = (identifier: IIdentifier): jwt.Signer => {
  const key = identifier.keys[0];
  return (data: string | Uint8Array): Promise<string> =>
    agent.keyManagerSignJWT({
      kid: key!.kid,
      data,
    });
};

export async function signJWT({
  identifier,
  payload,
  header,
  options,
}: {
  identifier: IIdentifier;
  payload: jwt.JWTPayload;
  header: jwt.JWTHeader;
  options?: Partial<jwt.JWTOptions>;
}) {
  const now = Math.floor(Date.now() / 1000);

  const fullPayload: jwt.JWTPayload = {
    ...payload,
    iss: identifier.did,
    aud: payload.aud ?? "",
    iat: now,
    exp: now + 2 * 60 * 60,
  };

  const opts: jwt.JWTOptions = {
    ...options,
    signer: getSigner(identifier),
    issuer: identifier.did,
  };

  return jwt.createJWT(fullPayload, opts, header);
}
