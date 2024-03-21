import * as Cord from '@cord.network/sdk';
// import { createDid } from './generateDid';
import { randomUUID } from 'crypto';
function getChallenge(): string {
    return Cord.Utils.UUID.generate();
}

import {
    buildVcFromContent,
    makePresentation,
    addProof,
  } from "@cord.network/vc-export";

  import { mnemonicGenerate } from '@polkadot/util-crypto';

  const {
    CORD_WSS_URL,
    AUTHOR_URI,
    DESIGNER_DID_NAME,
    CHAIN_SPACE_ID,
    MNEMONIC,
    CHAIN_SPACE_AUTH,
  } = process.env;
export const schemaData = require('../src/controller/demo.json');
export let authorIdentity: any = undefined;
export let issuerDidProperty: any = undefined;
export async function generateVC(schemaData:any,contentData:any) {

    // const contents = {
    //     email: "rithwik@gmail.com",
    //     name: contentData.name,
    //     dob: contentData.dob,
    //     gender: contentData.gender,
    //     mobile: contentData.mobile,
    //     location: contentData.location
    //   }
    const content = {
        email: contentData.email,
        name: contentData.name
      }
    // const space = {
    //     "uri": "space:cord:c37aYxSkivZj7fPmQMnRWT9W8EB2hjkAhqNEDkNk8NgbbaAmz",
    //     "authorization": "auth:cord:a3dMq7DDqds64c6LTPR2vx79FjydXPnVAPiRbwWKbf1pjnS3s",
    //     "mnemonic":"canoe energy penalty shock army gallery glide fabric dice judge escape dolphin clip imitate spin business fold sustain soda smart calm price regular crumble"
    // }

    
    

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
        content,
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
    return vc

    //  const holderKeys = Cord.Utils.Keys.generateKeypairs(
    //     space.mnemonic,
    //     'ed25519',
    // );

    // let vp = await makePresentation(
    //     [vc],
    //     issuerDid,
    //     async (data) => ({
    //         signature: holderKeys.assertionMethod.sign(data),
    //         keyType: holderKeys.assertionMethod.type,
    //         keyUri: `${issuerDid.uri}${
    //             issuerDid.assertionMethod![0].id
    //         }` as Cord.DidResourceUri,
    //     }),
    //     getChallenge(),
    //     {
    //         needSDR: true,
    //         selectedFields: ['gender', 'name'],
    //     },
    // );
    // console.dir(vp, { colors: true, depth: null });
}
export async function initCord() {
    Cord.ConfigService.set({ submitTxResolveOn: Cord.Chain.IS_IN_BLOCK });
    await Cord.connect(CORD_WSS_URL as string);
    // generateVC(schemaData,contentData)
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
  
  //   const mnemonic = mnemonicGenerate(24);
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
  
  //   await Cord.Chain.signAndSubmitTx(didCreationTx, submitterAccount);
  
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
