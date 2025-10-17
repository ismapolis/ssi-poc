import { OP } from "@sphereon/did-auth-siop";
import { getAuthRequest } from "./getAuthRequest.js";
import { createJwtCallback } from "./createJwtCallback.js";

async function main() {
  const response = await getAuthRequest("dbc2023");
  console.log(
    "Presentation Request Response:",
    JSON.stringify(response, null, 2)
  );

  const op = OP.builder()
    .withExpiresIn(6000)
    .withCreateJwtCallback(createJwtCallback())
    //.withVerifyJwtCallback(verifyJwtCallback)
    .build();
}

main().catch(console.error);
