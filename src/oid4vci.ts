import { v4 } from "uuid";
import { agent } from "./veramo/setup.js";
import { OpenID4VCIClient } from "@sphereon/oid4vci-client";
import * as jwt from "did-jwt";
import type { IIdentifier } from "@veramo/core";
import {
  Alg,
  type Jwt,
  type ProofOfPossessionCallbacks,
  type IssuerMetadata,
} from "@sphereon/oid4vci-common";

interface CreateCredentialOfferResponse {
  uri: string;
  userPinRequired: boolean;
}

async function getCredentialOffer(
  format: "ldp_vc" | "jwt_vc_json"
): Promise<CreateCredentialOfferResponse> {
  const credentialOffer = await fetch(
    "https://ssi.dutchblockchaincoalition.org/agent/webapp/credential-offers",
    {
      method: "post",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
      },

      //make sure to serialize your JSON body
      body: JSON.stringify({
        credentials: ["DIIPv2"],
        grants: {
          "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
            "pre-authorized_code": v4().substring(0, 10),
            user_pin_required: false,
          },
        },
        credentialDataSupplierInput: {
          firstName: "isma",
          lastName: "polis",
          email: "hello.world@gmail.com",
        },
      }),
    }
  );

  return (await credentialOffer.json()) as CreateCredentialOfferResponse;
}

async function signCallback(args: Jwt, kid?: string): Promise<string> {
  console.log("Sign callback called with args: " + JSON.stringify(args));
  console.log("Using kid on callback: " + kid);

  const getSigner = (identifier: IIdentifier): jwt.Signer => {
    const key = identifier.keys[0];
    return (data: string | Uint8Array): Promise<string> =>
      agent.keyManagerSignJWT({
        kid: key!.kid,
        data,
      });
  };

  async function signJWT({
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
      aud: payload.aud ?? "", // Provide a fallback value for aud
      iat: now,
      exp: now + 2 * 60 * 60, // 2h
    };

    const opts: jwt.JWTOptions = {
      ...options,
      signer: getSigner(identifier),
      issuer: identifier.did,
    };

    return jwt.createJWT(fullPayload, opts, header);
  }

  //This should get the correct identifier based on the kid passed in the args
  //For simplicity we just get the first one we created
  const identifier = await agent.didManagerGetByAlias({ alias: "my-jwk" });

  // Casting because veramo jwt typ just accept "JWT"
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

async function main() {
  //1. Get metadata from endpoint
  //needed to know credentials supported, and credentialDataSupplierInput
  const metadata_response = await fetch(
    "https://ssi.dutchblockchaincoalition.org/agent/.well-known/openid-credential-issuer"
  );
  const metadata_json = (await metadata_response.json()) as IssuerMetadata;
  console.log("Metadata from fetch: " + JSON.stringify(metadata_json));

  //2. Fetch credential offer
  const uri = await getCredentialOffer("jwt_vc_json");
  console.log("Credential offer: " + JSON.stringify(uri));

  //3. Create OID4VCI Client
  const client = await OpenID4VCIClient.fromURI({ uri: uri.uri });

  //4. Get access token from authorization server
  const accessToken = await client.acquireAccessToken();
  console.log("Access token: " + JSON.stringify(accessToken));

  //5. Create the proof of possession callbacks
  const callbacks: ProofOfPossessionCallbacks = {
    signCallback,
  };

  const did = await agent.didManagerGetOrCreate({
    alias: "my-jwk",
    provider: "did:jwk",
  });
  if (!did) {
    throw new Error("No DID found for the specified provider");
  }
  console.log("Using did: " + JSON.stringify(did));

  const did_document = await agent.resolveDid({ didUrl: did.did });

  const kid = did_document.didDocument?.verificationMethod?.[0]?.id;
  if (!kid) {
    throw new Error("No verification method found for the DID");
  }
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
  if (!credential) {
    throw new Error("No credential received");
  }

  const decoded = jwt.decodeJWT(credential);
  console.log(
    "Decoded credential: " + JSON.stringify(decoded.payload.vc, null, 2)
  );
}

main().catch(console.error);
