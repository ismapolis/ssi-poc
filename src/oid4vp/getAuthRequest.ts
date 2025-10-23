export interface CreateAuthRequestResponse {
  authRequestURI: string;
  authStatusURI: string;
  correlationId: string;
  definitionId: string;
}

export async function getAuthRequest(
  definitionId: string
): Promise<CreateAuthRequestResponse> {
  const credentialOffer = await fetch(
    `https://ssi.dutchblockchaincoalition.org/agent/webapp/definitions/${definitionId}/auth-requests`,
    {
      method: "post",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
      },
    }
  );

  return (await credentialOffer.json()) as CreateAuthRequestResponse;
}
