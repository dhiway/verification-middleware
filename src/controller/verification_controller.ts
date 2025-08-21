import express from 'express';
import fetch from 'node-fetch';
import xml2js from 'xml2js';
import { v4 as uuidv4 } from 'uuid';
import * as Cord from '@cord.network/sdk';
import tokens from "../orgs.json"; 

const {
    CORD_WSS_URL,
    CHAIN_SPACE_ID,
  } = process.env;
import { makeStatementsJsonLD, calculateVCHash, networkConnection, createHashfrmBuffer } from '../utils/utils';
import {
    VerifiableCredential,
    VerifiablePresentation,
    IContents,
    VCProof,
    ED25519Proof,
    CordSDRProof2024,
    CordProof2024,
    Warning,
    CustomError,
} from '../types';
import { logCredentialAccess } from '../utils/logcredential';

export function verifyDisclosedAttributes(
    content: IContents,
    schemaId: string | undefined,
    nonceMap: Record<string, string>,
    hashes: string[],
    attributes?: string[],
): void {
    if (!schemaId) throw 'schemaId is needed for SDR verification';

    const statements = makeStatementsJsonLD(content, schemaId);
    let filteredStatements = statements;
    if (attributes && attributes.length) {
        filteredStatements = Cord.Utils.DataUtils.filterStatements(
            statements,
            attributes,
        );
    }

    // iterate over statements to produce salted hashes
    const hashed = Cord.Utils.Crypto.hashStatements(filteredStatements, {
        nonces: nonceMap,
    });
    // check resulting hashes
    const digestsInProof = Object.keys(nonceMap);
    const { verified, errors } = hashed.reduce<{
        verified: boolean;
        errors: Error[];
    }>(
        (status, { saltedHash, statement, digest, nonce }) => {
            // check if the statement digest was contained in the proof and mapped it to a nonce
            if (!digestsInProof.includes(digest) || !nonce) {
                status.errors.push(
                    new Cord.Utils.SDKErrors.NoProofForStatementError(
                        statement,
                    ),
                );
                return { ...status, verified: false };
            }
            // check if the hash is whitelisted in the proof
            if (!hashes.includes(saltedHash)) {
                status.errors.push(
                    new Cord.Utils.SDKErrors.InvalidProofForStatementError(
                        statement,
                    ),
                );
                return { ...status, verified: false };
            }
            return status;
        },
        { verified: true, errors: [] },
    );
    if (verified !== true) {
        throw new Cord.Utils.SDKErrors.ContentUnverifiableError(
            'One or more statements in the content could not be verified',
            { cause: errors },
        );
    }
}



export async function verifyProofElement(
    proof: VCProof,
    credHash: string | Cord.HexString | undefined,
    vc: VerifiableCredential | undefined,
) {
    let cordProof2024Result
    let ed25519Signature2020
    let cordSDRProof2024
    if (proof.type === 'CordProof2024') {
        if (!proof.genesisHash) throw new CustomError('No genesis hash found', 'CordProof2024');
        await networkConnection(proof.genesisHash);
        /* verify the proof */
        let obj = proof as unknown as CordProof2024;

        if (obj.digest !== credHash) {
            throw new CustomError('credential Digest mismatch', 'CordProof2024');
        }
        if (
            obj.elementUri !== `${obj.identifier}:${credHash.replace('0x', '')}`
        ) {
            throw new CustomError('elementUri mismatch', 'CordProof2024');
        }
        try{
        cordProof2024Result = await Cord.Statement.verifyAgainstProperties(
            obj.elementUri,
            obj.digest,
            obj.creatorUri,
            obj.spaceUri,
            obj.schemaUri,
        );
        }catch{
        throw new CustomError('Failed to verifyAgainstProperties', 'CordProof2024');
        }
        if (!cordProof2024Result.isValid) {
            throw new CustomError('Failed to verify CordProof2024', 'CordProof2024');
        }
        return cordProof2024Result = {
            ...cordProof2024Result,
            type: "CordProof2024"
        }
    }
    // if (proof.type === 'Ed25519Signature2020') {
    //     // if (!proof.genesisHash) throw new CustomError('No genesis hash found', 'Ed25519Signature2020');
    //     // await networkConnection(proof.genesisHash);
    //     let obj = proof as unknown as ED25519Proof;
    //     let signature: any = obj.proofValue;
    //     /* this 'z' is from digitalbazaar/ed25519signature2020 project */
    //     /* TODO: use the above package to verify the proof */
    //     if (signature && signature[0] !== 'z') {
    //         throw new CustomError('proofValue not formated properly. Please refer to the standard','Ed25519Signature2020');
    //     }
    //     let str = signature.substr(1, signature.length);
    //     /* lets convert it to uint8array, and send to verification */
    //     let message = obj.challenge ?? credHash;
    //     if (!message)
    //         throw new CustomError('the challenge/digest passed for verification is invalid','Ed25519Signature2020');
    //     try{
    //     ed25519Signature2020 = await Cord.Did.verifyDidSignature({
    //         message,
    //         signature: base58Decode(str),
    //         keyUri: obj.verificationMethod as unknown as Cord.DidResourceUri,
    //     });
    //     }catch(e){
    //         throw new CustomError('Verify Didsignature Error', 'Ed25519Signature2020'); 
    //     }
    //     ed25519Signature2020 = {
    //         isValid: true,
    //         message: "Signature provided are valid",
    //         type: "Ed25519Signature2020"
    //     }
    //     return ed25519Signature2020
    //     /* all is good, no throw */
    // }
    if (proof.type === 'CordSDRProof2024') {
        if (!proof.genesisHash) throw new CustomError('No genesis hash found', 'CordSDRProof2024');
        try{
        await networkConnection(proof.genesisHash);
        let obj = proof as unknown as CordSDRProof2024;

        /* make sure from whats is present in content, we get back the same content nonces */
        let subject = vc?.credentialSubject
            ? { ...vc.credentialSubject }
            : { id: 'dummy', '@context': 'dummy' };
        delete subject.id;
        delete subject['@context'];

        cordSDRProof2024 = await verifyDisclosedAttributes(
            subject,
            vc?.credentialSchema?.$id,
            obj.nonceMap,
            obj.hashes,
            Object.keys(subject),
        );
        }catch(e){
        throw new CustomError('Error verifyDisclosedAttributes', 'CordSDRProof2024');
        }
        return cordSDRProof2024 = {
            isValid: true,
            type: "CordSDRProof2024"
        }
    }

}

export async function verifyVCJson(vc: any): Promise<{
    error: any[],
    checks: any[],
    warnings: any[],
    credential: VerifiableCredential,
    validUntil?: string,
    isExpired: boolean
}> {
    const results: any[] = [];
    const errorarray: any[] = [];
    const warningarray: any[] = [];
    const proofs: any = vc.proof;
    let credHash;

    /* digest may change depending on if its SDR based VC or simple VC */
    for (let i = 0; i < proofs.length; i++) {
        let obj = proofs[i];
        if (!obj) continue;
        if (obj.type === "CordSDRProof2024") {
            credHash = calculateVCHash(vc, obj.hashes);
        }
    }

    /* proof checks */
    for (let i = 1; i < proofs.length; i++) {
        let obj = proofs[i];
        if (!obj) continue;
        try {
            const dataProof = await verifyProofElement(obj, credHash, vc);
            results.push(dataProof);
        } catch (error: unknown) {
            if (error instanceof Warning) {
                warningarray.push({ isValid: false, message: error.message, type: error.type });
            } else if (error instanceof CustomError) {
                errorarray.push({ isValid: false, message: error.message, type: error.type });
            } else {
                errorarray.push({
                    isValid: false,
                    message: String(error),
                    type: "UnknownError"
                });
            }
        }
    }

    /* ✅ Expiry check */
    let isExpired = false;
    if (vc.validUntil) {
        const now = new Date();
        const expiryDate = new Date(vc.validUntil);
        if (expiryDate.getTime() < now.getTime()) {
            isExpired = true;
        }
    }

    return {
        error: errorarray,
        warnings: warningarray,
        checks: results,
        credential: vc,
        validUntil: vc.validUntil,
        isExpired
    };
}

export async function verifyVC(req: express.Request, res: express.Response) {
    const vcJson = req?.body;

    if (vcJson?.type?.[0] !== "VerifiableCredential") {
        return res.status(400).json({ error: "Invalid input! Not a valid Verifiable Credential" });
    }

    const vcId = vcJson.id;

    try {
        const verificationResponse = await verifyVCJson(vcJson);

        // Get orgid and orgname from request (attached by middleware)
        const orgId = (req as any).orgid;
        const orgName = (req as any).orgname;

        await logCredentialAccess(vcId, orgId, orgName);

        return res.status(200).json(verificationResponse);
    } catch (error: any) {
        return res.status(400).json({
            error: error.message || "An error occurred while verifying the credential"
        });
    }
}

export async function verifyPresentation(req: express.Request, res: express.Response) {
    const vpJson = req?.body
    const errorarray:any = [];
    const warningarray:any = [];
    const checksarray:any = [];
    if (vpJson.type[0] !== "VerifiablePresentation")
        return res.status(400).json({ payload: "Not a valid Verifiable Presentation" })
    const vpId = vpJson.id;
    let vcs = vpJson.VerifiableCredential;
    try {
        for (let i = 0; i < vcs.length; i++) {
            let vc = vcs[i];
            const verifyVcJson = await verifyVCJson(vc);
            if(verifyVcJson.error.length!== 0){
                errorarray.push(verifyVcJson.error);
            }
            if(verifyVcJson.warnings.length!== 0){
                warningarray.push(verifyVcJson.warnings);
            }
            checksarray.push(verifyVcJson.checks);
        }
        const orgId = (req as any).orgid;
        const orgName = (req as any).orgname;

        await logCredentialAccess(vpId, orgId, orgName);
        return res.status(200).json({error:errorarray,warning:warningarray,checks:checksarray,presentation:vpJson})
    }
    catch (error: any) {
        res.status(400).json({
            payload: error.message ? error.message : error
        })
    }

}


export async function verifyHash(
  req: express.Request,
  res: express.Response
) {
  const fileHash = req?.body.filehash;
  if (!fileHash) {
    return res.status(400).json({ err: "No file uploaded" });
  }
  try {
    if (CHAIN_SPACE_ID && fileHash) {
      Cord.ConfigService.set({ submitTxResolveOn: Cord.Chain.IS_IN_BLOCK });
      await Cord.connect(CORD_WSS_URL ?? "ws://localhost:9944");
      const Verified = await Cord.Statement.isStatementStored(
        fileHash as `0x${string}`,
        CHAIN_SPACE_ID
      );
      const api = Cord.ConfigService.get("api");
      if (Verified) {
        const space = Cord.Identifier.uriToIdentifier(CHAIN_SPACE_ID);
        const statementdetials = await api.query.statement.identifierLookup(
          fileHash as `0x${string}`,
          space
        );
        const identifier = statementdetials.toHuman();
        const digest = fileHash.replace(/^0x/, "");
        const statementId = `stmt:cord:${identifier}:${digest}`;
        const statementStatus =
          await Cord.Statement.fetchStatementDetailsfromChain(
            statementId as `stmt:cord:${string}`
          );
        if (statementStatus?.revoked) {
          return res.status(200).json({
            result: { revoke: true },
          });
        } else {
          const encodedIdentifierDetails =
            await api.query.identifier.identifiers(
              identifier as string,
              "Statement"
            );
          const blockjson = JSON.parse(encodedIdentifierDetails.toString());

          if (statementdetials) {
            console.log(statementdetials?.createdAtHash?.toString());
            Cord.disconnect();
            return res.status(200).json({
              result: { blockHash: blockjson[0].location.height },
            });
          }
        }
      } else {
        Cord.disconnect();
        return res.status(400).json({ err: "Not anchord on chain" });
      }
    } else {
      return res.status(400).json({ err: "Chain space id did not found" });
    }
  } catch (error: any) {
    res.status(400).json({
      err: error.message ? error.message : error,
    });
  }
}

export async function verifyDocument(
  req: express.Request,
  res: express.Response
) {
    const file = req.file;
    if (!file) {
        return res.status(404).json({   message: "File not uploaded",  "data": null   });
    }
    const fileHash = await createHashfrmBuffer(file.buffer)
  try {
    if (CHAIN_SPACE_ID && fileHash) {
      Cord.ConfigService.set({ submitTxResolveOn: Cord.Chain.IS_IN_BLOCK });
      await Cord.connect(CORD_WSS_URL ?? "ws://localhost:9944");
      const Verified = await Cord.Statement.isStatementStored(
        fileHash as `0x${string}`,
        CHAIN_SPACE_ID
      );
      const api = Cord.ConfigService.get("api");
      console.log("Verified", Verified);
      if (Verified) {
        const space = Cord.Identifier.uriToIdentifier(CHAIN_SPACE_ID);
        const statementdetials = await api.query.statement.identifierLookup(
          fileHash as `0x${string}`,
          space
        );
        const identifier = statementdetials.toHuman();
        const digest = fileHash.replace(/^0x/, "");
        const statementId = `stmt:cord:${identifier}:${digest}`;
        const statementStatus =
          await Cord.Statement.fetchStatementDetailsfromChain(
            statementId as `stmt:cord:${string}`
          );
        if (statementStatus?.revoked) {
          return res.status(200).json({
            result: { revoke: true },
          });
        } else {
          const encodedIdentifierDetails =
            await api.query.identifier.identifiers(
              identifier as string,
              "Statement"
            );
          const blockjson = JSON.parse(encodedIdentifierDetails.toString());

          if (statementdetials) {
            Cord.disconnect();
            return res.status(200).json({
              result: { "message": "Blockhash retrieved successfully" ,data: {"blockHash":blockjson[0].location.height} },
            });
          }
        }
      }else{
        Cord.disconnect();
        return res.status(404).json({ message: "Not anchord on chain",  "data": null});
      }
    } else {
      return res.status(500).json({ message: "An unexpected error occurred",  "data": null });
    }
  } catch (error: any) {
    res.status(400).json({
      "message":error.message ? error.message : error,
      data: null
    });
  }
}
