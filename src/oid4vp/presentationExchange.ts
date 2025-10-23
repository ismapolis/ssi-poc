import { agent } from "../veramo/setup.js";
import {
  PEX,
  type IPresentationDefinition,
  type PresentationSignCallBackParams,
  type VerifiablePresentationResult,
} from "@sphereon/pex";
import type {
  IPresentation,
  IVerifiableCredential,
  IVerifiablePresentation,
  W3CVerifiablePresentation,
} from "@sphereon/ssi-types";
import type {
  ICreateVerifiablePresentationArgs,
  PresentationPayload,
  VerifiableCredential,
  W3CVerifiableCredential,
} from "@veramo/core";
import { createJWT } from "did-jwt";
import { signJWT } from "../common/signJWT.js";
import { retrieveWellknown } from "@sphereon/oid4vci-client";

export const presentationExchangeFlow = async (
  presentationDef: IPresentationDefinition
): Promise<{ vpResult: VerifiablePresentationResult; holderDid: string }> => {
  const selectedVC = await selectCredential(presentationDef);

  // verify the JWT VC to get normalized w3c vc
  const verificationResult = await agent.verifyCredential({
    credential: selectedVC,
  });

  const verifiableCredential =
    verificationResult.verifiableCredential as VerifiableCredential;

  const holderDID = verifiableCredential.credentialSubject.id!;

  // use jwt vc
  const presentation = await createPresentation(
    presentationDef,
    [selectedVC],
    holderDID
  );

  return { vpResult: presentation, holderDid: holderDID };
};

export async function selectCredential(
  presentationDef: IPresentationDefinition
): Promise<IVerifiableCredential> {
  const pex = new PEX();

  const storesIdentifiers = await agent.didManagerFind();
  const holderDids = storesIdentifiers.map((i) => i.did);
  const storedVCs = await agent.dataStoreORMGetVerifiableCredentials({});
  const verifiableCredentials: IVerifiableCredential[] = storedVCs
    .map((vc) => vc.verifiableCredential)
    .filter((vc): vc is IVerifiableCredential => !!vc);

  // verifiableCredentials is a list of normalized w3c vc
  // srMatches returns jwt vc
  const srMatches = pex.selectFrom(presentationDef, verifiableCredentials, {
    holderDIDs: holderDids,
  });

  const selectedVCs = srMatches.verifiableCredential ?? [];

  if (!selectedVCs.length) {
    throw new Error("No matching verifiable credentials found");
  }

  // for simplicity, just take the first one
  return selectedVCs[0] as IVerifiableCredential;
}

export async function createPresentation(
  presentationDef: IPresentationDefinition,
  selectedVC: IVerifiableCredential[],
  holderDID: string
) {
  const pex = new PEX();

  // just check credentials, necessary before verifiablePresentationFrom()
  pex.evaluateCredentials(presentationDef, selectedVC);

  const presentationResult = pex.verifiablePresentationFrom(
    presentationDef,
    selectedVC,
    signPresentationCallback,
    {
      holderDID,
    }
  );

  return presentationResult;
}

/**
 * Creates a json vp with a JwtProof2020 proof, embedding a jwt_vc
 *
 * Veramo decodes jwt vc inside a vp, breaking compatibility with
 * definitions expecting `format: "jwt_vc"`. To fix this, the vc
 * injected as a string before signing the vp.
 */

export async function signPresentationCallback(
  callBackParams: PresentationSignCallBackParams
): Promise<IVerifiablePresentation> {
  const { presentation, options, selectedCredentials } = callBackParams;
  const { signatureOptions, proofOptions, holderDID } = options;

  const credential = selectedCredentials;
  const w3cCredential = credential as W3CVerifiableCredential[];

  const payload: PresentationPayload = {
    holder: holderDID as string,
    verifiableCredential: w3cCredential,
  };

  const args: ICreateVerifiablePresentationArgs = {
    presentation: payload,
    proofFormat: "jwt",
  };

  const veramovp = await agent.createVerifiablePresentation(args);

  const vp = veramovp.proof.jwt as unknown as IVerifiablePresentation;

  return vp;
}
