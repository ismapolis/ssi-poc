import { v4 } from "uuid";
import { OpenID4VCIClient } from "@sphereon/oid4vci-client";
import {
  Alg,
  type ProofOfPossessionCallbacks,
  type IssuerMetadata,
} from "@sphereon/oid4vci-common";
import * as jwt from "did-jwt";
import { agent } from "../veramo/setup.js";
import { getCredentialOffer } from "./getCredentialOffer.js";
import { signCallback } from "./signCallback.js";

export async function mainFlow() {
  const metadata_response = await fetch(
    "https://ssi.dutchblockchaincoalition.org/agent/.well-known/openid-credential-issuer"
  );
  const metadata_json = (await metadata_response.json()) as IssuerMetadata;
  console.log("Metadata from fetch: " + JSON.stringify(metadata_json));

  const uri = await getCredentialOffer();
  console.log("Credential offer: " + JSON.stringify(uri));

  const client = await OpenID4VCIClient.fromURI({ uri: uri.uri });
  const accessToken = await client.acquireAccessToken();
  console.log("Access token: " + JSON.stringify(accessToken));

  const callbacks: ProofOfPossessionCallbacks = { signCallback };

  const did = await agent.didManagerGetOrCreate({
    alias: "my-jwk",
    provider: "did:jwk",
  });
  if (!did) throw new Error("No DID found for the specified provider");
  console.log("Using did: " + JSON.stringify(did));

  const did_document = await agent.resolveDid({ didUrl: did.did });
  const kid = did_document.didDocument?.verificationMethod?.[0]?.id;
  if (!kid) throw new Error("No verification method found for the DID");
  console.log("Using kid: " + kid);

  const credentialResponse = await client.acquireCredentials({
    credentialTypes: "DIIPv2",
    proofCallbacks: callbacks,
    format: "jwt_vc_json",
    alg: Alg.ES256K,
    kid,
    jti: v4(),
  });
  console.log(JSON.stringify(credentialResponse, null, 2));

  const credential = credentialResponse.credential as string;
  if (!credential) throw new Error("No credential received");

  const decoded = jwt.decodeJWT(credential);
  console.log(
    "Decoded credential: " + JSON.stringify(decoded.payload.vc, null, 2)
  );
}
