import * as Cord from '@cord.network/sdk';
  const {
    CORD_WSS_URL,
    AUTHOR_URI,
    CHAIN_SPACE_ID,
    MNEMONIC,
    CHAIN_SPACE_AUTH,
  } = process.env;

export let authorIdentity: any = undefined;
export let issuerDidProperty: any = undefined;

export async function initCord(networkJson:any) {
    Cord.ConfigService.set({ submitTxResolveOn: Cord.Chain.IS_IN_BLOCK });
    await Cord.connect(networkJson?networkJson.networkWss as string:CORD_WSS_URL as string);
    authorIdentity = Cord.Utils.Crypto.makeKeypairFromUri(
        networkJson?networkJson.anchorUri as string:AUTHOR_URI as string,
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

