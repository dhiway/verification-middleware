import * as Cord from "@cord.network/sdk";
const { CORD_WSS_URL, AUTHOR_URI, CHAIN_SPACE_ID, MNEMONIC, CHAIN_SPACE_AUTH } =
  process.env;

export let authorIdentity: any = undefined;
export let issuerDidProperty: any = undefined;

export async function initCord(networkJson: any) {
  Cord.ConfigService.set({ submitTxResolveOn: Cord.Chain.IS_IN_BLOCK });
  await Cord.connect(
    networkJson ? (networkJson.networkWss as string) : (CORD_WSS_URL as string)
  );
  authorIdentity = Cord.Utils.Crypto.makeKeypairFromUri(
    networkJson ? (networkJson.anchorUri as string) : (AUTHOR_URI as string),
    "sr25519"
  );
}
