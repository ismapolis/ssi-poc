import { v4 } from "uuid";

export interface CreateCredentialOfferResponse {
  uri: string;
  userPinRequired: boolean;
}

export async function getCredentialOffer(): Promise<CreateCredentialOfferResponse> {
  const credentialOffer = await fetch(
    "https://ssi.dutchblockchaincoalition.org/agent/webapp/credential-offers",
    {
      method: "post",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
      },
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
          emailAddress: "hello.world@gmail.com",
        },
      }),
    }
  );

  return (await credentialOffer.json()) as CreateCredentialOfferResponse;
}
