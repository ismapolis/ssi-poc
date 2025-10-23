import type {
  IDIDManager,
  IResolver,
  IDataStore,
  IDataStoreORM,
  IKeyManager,
  ICredentialPlugin,
} from "@veramo/core";
import { createAgent } from "@veramo/core";
import { DIDManager } from "@veramo/did-manager";
import { KeyManager } from "@veramo/key-manager";
import { KeyManagementSystem, SecretBox } from "@veramo/kms-local";
import { CredentialPlugin } from "@veramo/credential-w3c";
import { DIDResolverPlugin } from "@veramo/did-resolver";
import { Resolver } from "did-resolver";
import { KeyDIDProvider, getDidKeyResolver } from "@veramo/did-provider-key";
import {
  Entities,
  KeyStore,
  DIDStore,
  PrivateKeyStore,
  migrations,
  DataStoreORM,
  DataStore,
} from "@veramo/data-store";
import { DataSource } from "typeorm";
import { getDidJwkResolver, JwkDIDProvider } from "@veramo/did-provider-jwk";

const DATABASE_FILE = "database.sqlite";

const KMS_SECRET_KEY =
  "3ef29e0494b48f65517b47085b71c3f9c5b54bd37c8bc800035c4039b8c5e6f6";

const dbConnection = new DataSource({
  type: "sqlite",
  database: DATABASE_FILE,
  synchronize: false,
  migrations,
  migrationsRun: true,
  logging: ["error", "info", "warn"],
  entities: Entities,
}).initialize();

export const agent = createAgent<
  IDIDManager &
    IKeyManager &
    IDataStore &
    IDataStoreORM &
    IResolver &
    ICredentialPlugin
>({
  plugins: [
    new KeyManager({
      store: new KeyStore(dbConnection),
      kms: {
        local: new KeyManagementSystem(
          new PrivateKeyStore(dbConnection, new SecretBox(KMS_SECRET_KEY))
        ),
      },
    }),
    new DIDManager({
      store: new DIDStore(dbConnection),
      defaultProvider: "did:jwk",
      providers: {
        "did:key": new KeyDIDProvider({ defaultKms: "local" }),
        "did:jwk": new JwkDIDProvider({ defaultKms: "local" }),
      },
    }),
    new DIDResolverPlugin({
      resolver: new Resolver({
        ...getDidKeyResolver(),
        ...getDidJwkResolver(),
      }),
    }),
    new CredentialPlugin(),
    new DataStore(dbConnection),
    new DataStoreORM(dbConnection),
  ],
});
