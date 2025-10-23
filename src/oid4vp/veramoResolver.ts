import type { IAgent } from "@veramo/core";
import type { IResolver } from "@veramo/core-types";
import type { DIDResolutionResult } from "did-resolver";

export function veramoResolver(agent: IAgent & IResolver) {
  return {
    resolve: async (did: string): Promise<DIDResolutionResult> => {
      const result = await agent.resolveDid({ didUrl: did });

      return {
        ...result,
        didDocument: result.didResolutionMetadata.error
          ? null
          : result.didDocument,
      };
    },
  };
}
