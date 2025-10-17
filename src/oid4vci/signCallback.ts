import { agent } from "../veramo/setup.js";
import type { Jwt } from "@sphereon/oid4vci-common";
import { signJWT } from "../common/signJWT.js";

export async function signCallback(args: Jwt, kid?: string): Promise<string> {
  console.log("Sign callback called with args: " + JSON.stringify(args));
  console.log("Using kid on callback: " + kid);

  const identifier = await agent.didManagerGetByAlias({ alias: "my-jwk" });

  const header: any = {
    alg: args.header.alg,
    typ: "openid4vci-proof+jwt",
    kid: kid,
  };

  return signJWT({
    identifier,
    payload: args.payload,
    header,
  });
}
