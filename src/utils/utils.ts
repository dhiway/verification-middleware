import { hexToBn } from '@polkadot/util';

import * as Cord from '@cord.network/sdk';

import { VerifiableCredential, IContents } from '../types';

import networksJson from '../networks.json';

import { initCord } from "../init";
interface NonceMap {
    [key: string]: string; // or any other type that `nonce` might be
}

export function calculateVCHash(
    vc: VerifiableCredential,
    contentHashes: Cord.HexString[] | undefined,
): Cord.HexString {
    const { issuanceDate, validFrom, validUntil, issuer, credentialSubject } =
        vc;

    let newCredContent: IContents = {
        issuanceDate,
        validFrom,
        validUntil,
        issuer,
        credentialSubject,
    };
    if (contentHashes) {
        newCredContent = {
            issuanceDate,
            validFrom,
            validUntil,
            issuer,
            holder: credentialSubject.id,
            contentHashes,
        };
    }
    const serializedCred = Cord.Utils.Crypto.encodeObjectAsStr(newCredContent);
    const credHash = Cord.Utils.Crypto.hashStr(serializedCred);

    return credHash;
}

function jsonLDcontents(
    contents: IContents,
    schemaId: string,
): Record<string, unknown> {
    const result: Record<string, unknown> = {};

    const flattenedContents = Cord.Utils.DataUtils.flattenObject(
        contents || {},
    );
    const vocabulary = `${schemaId}#`;
    result['@context'] = { '@vocab': vocabulary };

    Object.entries(flattenedContents).forEach(([key, value]) => {
        result[vocabulary + key] = value;
    });

    return result;
}

export function toJsonLD(
    contents: IContents,
    schemaId: string,
): Record<string, unknown> {
    const credentialSubject = jsonLDcontents(contents, schemaId);
    return credentialSubject;
}

export function makeStatementsJsonLD(
    contents: IContents,
    schemaId: string,
): string[] {
    const normalized = jsonLDcontents(contents, schemaId);
    return Object.entries(normalized).map(([key, value]) =>
        JSON.stringify({ [key]: value }),
    );
}

export function hashContents(
    contents: IContents,
    schemaId: string,
    options: Cord.Utils.Crypto.HashingOptions & {
        selectedAttributes?: string[];
    } = {},
): {
    hashes: Cord.HexString[];
    nonceMap: Record<string, string>;
} {
    // use canonicalisation algorithm to make hashable statement strings
    const statements = makeStatementsJsonLD(contents, schemaId);

    let filteredStatements = statements;
    if (options.selectedAttributes && options.selectedAttributes.length) {
        filteredStatements = Cord.Utils.DataUtils.filterStatements(
            statements,
            options.selectedAttributes,
        );
    }

    // iterate over statements to produce salted hashes
    const processed = Cord.Utils.Crypto.hashStatements(
        filteredStatements,
        options,
    );

    // produce array of salted hashes to add to credential
    const hashes = processed
        .map(({ saltedHash }) => saltedHash)
        .sort((a, b) => hexToBn(a).cmp(hexToBn(b)));

    // produce nonce map, where each nonce is keyed with the unsalted hash
    const nonceMap: NonceMap = {};
    processed.forEach(({ digest, nonce, statement }) => {
        // throw if we can't map a digest to a nonce - this should not happen if the nonce map is complete and the credential has not been tampered with
        if (!nonce)
            throw new Cord.Utils.SDKErrors.ContentNonceMapMalformedError(
                statement,
            );
        nonceMap[digest] = nonce;
    }, {});
    return { hashes, nonceMap };
}

export async function networkConnection(genesisHash: string) {
    const filterNetwork = networksJson.filter((item) => { return item.genesisHash == genesisHash })
    console.log("filterNetwork", filterNetwork)
    if (filterNetwork.length > 0) {
        await initCord(filterNetwork[0])
        return true
    }
    else {
       throw "No a valid network found"
    }
}

export async function createHashfrmBuffer(Buffer: Buffer) {
    const hashHex = await Cord.Utils.Crypto.hashStr(Buffer);
    return hashHex;
}

export async function getEntriesByTxHash(
  api: Cord.ApiPromise,
  tx_hash: string
): Promise<{ registry_id: string; registry_entry_id: string | null }[]> {
  try {
    // Get all key-value pairs
    const entries = await api.query.entry.hashToIdentifier.entries(tx_hash);

    const matches = entries
      .filter(([key]) => {
        const [hash] = key.args; // first key is the tx hash
        return hash.toHex() === tx_hash;
      })
      .map(([key, value]) => {
        const [, registry_id] = key.args; // second key is registry_id
        return {
          registry_id: registry_id.toHuman() as string,
          registry_entry_id: value.isNone ? null : value.unwrap().toHuman() as string,
        };
      });

    return matches;
  } catch (error: any) {
    console.error(`❌ Error querying entries: ${error.message}`);
    throw error;
  }
}


