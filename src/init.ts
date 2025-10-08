import * as Cord from "@cord.network/sdk";
const { CORD_WSS_URL } = process.env;

export async function initCord(networkJson: any) {
  Cord.ConfigService.set({ submitTxResolveOn: Cord.Chain.IS_IN_BLOCK });
  await Cord.connect(
    networkJson ? (networkJson.networkWss as string) : (CORD_WSS_URL as string)
  );
}
