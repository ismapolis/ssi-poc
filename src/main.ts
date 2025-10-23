import { getCredentialFlow } from "./oid4vci/main.js";

export async function main() {
  await getCredentialFlow();
}

main().catch(console.error);
