import {
  OP,
  PresentationDefinitionLocation,
  ResponseIss,
  VerifiableCredentialTypeFormat,
  VerifiablePresentationTypeFormat,
  VPTokenLocation,
  type PresentationExchangeResponseOpts,
} from "@sphereon/did-auth-siop";
import { getAuthRequest } from "./getAuthRequest.js";
import { createJwtCallback, verifyJwtCallback } from "./jwtCallbacks.js";
import { presentationExchangeFlow } from "./presentationExchange.js";

async function sendPresentationFlow() {
  const requestResponse = await getAuthRequest("dbc2023");

  const op = OP.builder()
    .withExpiresIn(6000)
    .withCreateJwtCallback(createJwtCallback)
    .withVerifyJwtCallback(verifyJwtCallback)
    .build();

  const verifiedReq = await op.verifyAuthorizationRequest(
    requestResponse.authRequestURI
  );

  console.log(
    "Presentation Definition:",
    JSON.stringify(verifiedReq.presentationDefinitions, null, 2)
  );

  // just checking the first presentation definition
  const { vpResult, holderDid } = await presentationExchangeFlow(
    verifiedReq.presentationDefinitions![0]?.definition!
  );

  /*
  console.log(
    "Credential Presentation Result from:",
    JSON.stringify(vpResult, null, 2)
  );
  */

  const vpOpt: PresentationExchangeResponseOpts = {
    presentationSubmission: {
      id: "BUqomrEWv_6ZI12FtAZQL",
      definition_id: "dbc2023",
      descriptor_map: [
        {
          id: "4ce7aff1-0234-4f35-9d21-251668a60950",
          format: "jwt_vp_json",
          path: "$",
          path_nested: {
            id: "1f5f6150-488a-423b-8eb5-807f724e630f",
            format: "jwt_vc_json",
            path: "$.vp.verifiableCredential[0]",
          },
        },
      ],
    },
    verifiablePresentations: vpResult.verifiablePresentations,
  };

  console.log(
    "Presentation Exchange Response Opts:",
    JSON.stringify(vpOpt, null, 2)
  );

  const authRespWithJWT = await op.createAuthorizationResponse(verifiedReq, {
    presentationExchange: vpOpt,
    issuer: holderDid,
  });

  const authResponse = await op.submitAuthorizationResponse(authRespWithJWT);
  console.log("Auth Response:", JSON.stringify(authResponse, null, 2));
}

sendPresentationFlow().catch(console.error);
