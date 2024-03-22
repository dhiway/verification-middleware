import * as Cord from '@cord.network/sdk';
import { v4 as uuidv4 } from 'uuid';

import {
    buildVcFromContent,
    makePresentation,
    addProof,
  } from "@cord.network/vc-export";

  import { mnemonicGenerate } from '@polkadot/util-crypto';

  const {
    CORD_WSS_URL,
    AUTHOR_URI,
    WALLET_URL,
    CHAIN_SPACE_ID,
    MNEMONIC,
    CHAIN_SPACE_AUTH,
  } = process.env;
export let authorIdentity: any = undefined;
export let issuerDidProperty: any = undefined;
export async function generateVC(schemaData:any,contentData:any) {
   
    const issuerKeys = Cord.Utils.Keys.generateKeypairs(
        MNEMONIC as string,
        'ed25519'
    );

    const { mnemonic: issuerMnemonic, document: issuerDid } =
    await fetchDid(authorIdentity,MNEMONIC as string);
    issuerDidProperty = issuerDid

    let schemaName =
    schemaData.title + ':' + Cord.Utils.UUID.generate();
    schemaData.title = schemaName;
    const schemaUri = await Cord.Schema.dispatchToChain(
        schemaData,
        issuerDid.uri,
        authorIdentity,
        CHAIN_SPACE_AUTH as string,
        async ({ data }) => ({
            signature: issuerKeys.authentication.sign(data),
            keyType: issuerKeys.authentication.type,
        }),
    );
    console.log(`✅ Schema - ${schemaUri} - added!`);

    console.log(`\n❄️  Statement Creation `);
    let newCredContent = await buildVcFromContent(
        schemaData,
        contentData.doctype,
        issuerDid,
        issuerDid.uri,
        {
            spaceUri: 'space:cord:c32mVyWHtmru3WtDakq9dKuwpk24Refzbk27Y38Ld9YUXKR47',
            schemaUri: schemaUri,
        },
    );
    let vc:any= await addProof(
        newCredContent,
        async (data) => ({
            signature: await issuerKeys.assertionMethod.sign(data),
            keyType: issuerKeys.assertionMethod.type,
            keyUri: `${issuerDid.uri}${
                issuerDid.assertionMethod![0].id
            }` as Cord.DidResourceUri,
        }),
        issuerDid,
        { spaceUri: CHAIN_SPACE_ID, schemaUri, needSDR: true },
    );
    console.dir(vc, {
        depth: null,
        colors: true,
    });

    const statement= await Cord.Statement.dispatchRegisterToChain(
        vc?.proof[1],
        issuerDid.uri,
        authorIdentity,
        CHAIN_SPACE_AUTH as `auth:cord:${string}`,
        async ({ data }) => ({
            signature: issuerKeys.authentication.sign(data),
            keyType: issuerKeys.authentication.type,
        }),
    );
    console.log(`✅ Statement element registered - ${statement}`);

    const uid = uuidv4()
    const dataDocument = {
        document: "document",
        vc,
    };
    
    await fetch(

        `${WALLET_URL}/api/v1/message/${savedUser.did}`,
        {
            body: JSON.stringify({
                id: uid,
                type: "identity",
                fromDid: issuerDidProperty.uri,
                toDid: contentData.holderDid,
                message: dataDocument,
                details: {
                    meta: 'dhiwallet',
                    documentTitle: "vc",
                },
            }),
            method: "POST",
            headers: {
                "Content-Type": "application/json",
            },
        }
    )


    return vc
}
export async function initCord() {
    Cord.ConfigService.set({ submitTxResolveOn: Cord.Chain.IS_IN_BLOCK });
    await Cord.connect(CORD_WSS_URL as string);
    authorIdentity = Cord.Utils.Crypto.makeKeypairFromUri(
        AUTHOR_URI as string,
        'sr25519',
    );
}

export async function fetchDid(
    submitterAccount: Cord.CordKeyringPair,
    mnemonic:string
  ) {
    const api = Cord.ConfigService.get('api');
  
    const {
        authentication,
        keyAgreement,
        assertionMethod,
        capabilityDelegation,
    } = Cord.Utils.Keys.generateKeypairs(mnemonic,"ed25519");
    // Get tx that will create the DID on chain and DID-URI that can be used to resolve the DID Document.
    const didCreationTx = await Cord.Did.getStoreTx(
        {
            authentication: [authentication],
            keyAgreement: [keyAgreement],
            assertionMethod: [assertionMethod],
            capabilityDelegation: [capabilityDelegation],
            // Example service.
            service: [
                {
                    id: '#my-service',
                    type: ['service-type'],
                    serviceEndpoint: ['https://www.example.com'],
                },
            ],
        },
        submitterAccount.address,
        async ({ data }) => ({
            signature: authentication.sign(data),
            keyType: authentication.type,
        }),
    );
    
    const didUri = Cord.Did.getDidUriFromKey(authentication);
    const encodedDid = await api.call.didApi.query(Cord.Did.toChain(didUri));
    const { document } = Cord.Did.linkedInfoFromChain(encodedDid);
  
    if (!document) {
        throw new Error('DID was not successfully created.');
    }
    
    return { mnemonic, document: document };
  }
  
  export async function createPresentation(vc: any, challenge: string, fields: Array<string>, holderResponse: any, holdermnemonic: any) {
    const holderKeys = Cord.Utils.Keys.generateKeypairs(
        holdermnemonic,
        'ed25519',
      );
      const { mnemonic: holderMnemonic, document: holderDid } =
      await fetchDid(authorIdentity,holdermnemonic);
      let vp = await makePresentation(
        [vc],
        holderDid,
        async (data) => ({
          signature: holderKeys.assertionMethod.sign(data),
          keyType: holderKeys.assertionMethod.type,
          keyUri: `${holderDid.uri}${
            holderDid.assertionMethod![0].id
        }` as Cord.DidResourceUri,
        }),
        challenge,
        {
          needSDR: true,
          selectedFields: fields ?? [],
        }
      );
      return vp
  }

export async function createDid(
    submitterAccount: Cord.CordKeyringPair
  ) {
    const api = Cord.ConfigService.get('api');
  
    const mnemonic = mnemonicGenerate(24);
    const {
        authentication,
        keyAgreement,
        assertionMethod,
        capabilityDelegation,
    } = Cord.Utils.Keys.generateKeypairs(mnemonic,"ed25519");
    // Get tx that will create the DID on chain and DID-URI that can be used to resolve the DID Document.
    const didCreationTx = await Cord.Did.getStoreTx(
        {
            authentication: [authentication],
            keyAgreement: [keyAgreement],
            assertionMethod: [assertionMethod],
            capabilityDelegation: [capabilityDelegation],
            // Example service.
            service: [
                {
                    id: '#my-service',
                    type: ['service-type'],
                    serviceEndpoint: ['https://www.example.com'],
                },
            ],
        },
        submitterAccount.address,
        async ({ data }) => ({
            signature: authentication.sign(data),
            keyType: authentication.type,
        }),
    );
  
    await Cord.Chain.signAndSubmitTx(didCreationTx, submitterAccount);
  
    const didUri = Cord.Did.getDidUriFromKey(authentication);
    const encodedDid = await api.call.didApi.query(Cord.Did.toChain(didUri));
    const { document } = Cord.Did.linkedInfoFromChain(encodedDid);
  
    if (!document) {
        throw new Error('DID was not successfully created.');
    }
    
    return { mnemonic, document: document };
  }
