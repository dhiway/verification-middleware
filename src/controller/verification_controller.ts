import express from 'express';
import fetch from 'node-fetch';
import xml2js from 'xml2js';
import { generateVC, authorIdentity, fetchDid } from "../init";
import { v4 as uuidv4 } from 'uuid';
import * as Cord from '@cord.network/sdk';
import { base58Decode } from '@polkadot/util-crypto';

import { makeStatementsJsonLD, calculateVCHash,networkConnection } from '../utils/utils';
import {
    VerifiableCredential,
    VerifiablePresentation,
    IContents,
    VCProof,
    ED25519Proof,
    CordSDRProof2024,
    CordProof2024,
} from '../types';

export function verifyDisclosedAttributes(
    content: IContents,
    schemaId: string | undefined,
    nonceMap: Record<string, string>,
    hashes: string[],
    attributes?: string[],
): void {
    // apply defaults
    // use canonicalisation algorithm to make hashable statement strings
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
        await networkConnection(proof.genesisHash);
        /* verify the proof */
        let obj = proof as unknown as CordProof2024;
        
        if (obj.digest !== credHash) {
            throw 'credential Digest mismatch';
        }
        if (
            obj.elementUri !== `${obj.identifier}:${credHash.replace('0x', '')}`
        ) {
            throw 'elementUri mismatch';
        }

        cordProof2024Result = await Cord.Statement.verifyAgainstProperties(
            obj.elementUri,
            obj.digest,
            obj.creatorUri,
            obj.spaceUri,
            obj.schemaUri,
        );
        if (!cordProof2024Result.isValid) {
            throw 'Failed to verify CordProof2024';
        }
        return cordProof2024Result={
            ...cordProof2024Result,
            type: "cordProof2024"
        }
    }
    if (proof.type === 'Ed25519Signature2020') {
       await networkConnection(proof.genesisHash);
        let obj = proof as unknown as ED25519Proof;
        let signature: any = obj.proofValue;
        /* this 'z' is from digitalbazaar/ed25519signature2020 project */
        /* TODO: use the above package to verify the proof */
        if (signature && signature[0] !== 'z') {
            throw 'proofValue not formated properly. Please refer to the standard';
        }
        let str = signature.substr(1, signature.length);
        /* lets convert it to uint8array, and send to verification */
        let message = obj.challenge ?? credHash;
        if (!message)
            throw 'the challenge/digest passed for verification is invalid';
        ed25519Signature2020 =  await Cord.Did.verifyDidSignature({
            message,
            signature: base58Decode(str),
            keyUri: obj.verificationMethod as unknown as Cord.DidResourceUri,
        });
        ed25519Signature2020 ={
            isValid: true,
            message:"Signature provided are valid",
            type:"ed25519Signature2020"
        }
        return ed25519Signature2020
        /* all is good, no throw */
    }
    if (proof.type === 'CordSDRProof2024') {
        await networkConnection(proof.genesisHash);
        let obj = proof as unknown as CordSDRProof2024;

        /* make sure from whats is present in content, we get back the same content nonces */
        let subject = vc?.credentialSubject
            ? { ...vc.credentialSubject }
            : { id: 'dummy', '@context': 'dummy' };
        delete subject.id;
        delete subject['@context'];

        cordSDRProof2024  = await verifyDisclosedAttributes(
            subject,
            vc?.credentialSchema?.$id,
            obj.nonceMap,
            obj.hashes,
            Object.keys(subject),
        );
        return cordSDRProof2024={
            verified:true,
            type:"cordSDRProof2024"
        }
    }
}

export async function verifyVCJson(vc:any): Promise<void> {
    /* proof check */
    const results:any = [];
    const proofs: any = vc.proof;

    let credHash

    /*
    /* digest may change depending on if its SDR based VC or simple VC */
    for (let i = 0; i < proofs.length; i++) {
        let obj = proofs[i];
        if (!obj) continue;
        if (obj.type === 'CordSDRProof2024') {
            credHash = calculateVCHash(vc, obj.hashes);
        }
    }
    /* assumption is one is getting the vc with proof here */
    // let identifier = vc.id;

    for (let i = 0; i < proofs.length; i++) {
        let obj = proofs[i];
        if (!obj) continue;
        const dataProof = await verifyProofElement(obj, credHash, vc);
        results.push(dataProof)
    }
    return results
}
export async function verifyVC(req: express.Request,  res: express.Response) {
    // console.log("reqdata",req.body)
    const vcJson = req?.body
      if(vcJson?.genesisHash){
          try {
            const verificationResponse = await verifyVCJson(vcJson)
            console.log('verificationResponse',verificationResponse)
            return res.status(200).json({
                verificationResponse
            })
          }
          catch(error){
            console.log("error",error)
          }
      }

}

export async function verifyPresentation(req: express.Request,  res: express.Response) {
    const vpJson = req?.body
    console.log("vpJson")
    if(vpJson?.genesisHash){
        const getGenesisHash  = vpJson?.genesisHash
          try {
            const networkConnectionCheck = await networkConnection(getGenesisHash)
            if(networkConnectionCheck){
                await verifyProofElement(vpJson.proof as VCProof, undefined, undefined);

                let vcs = vpJson.VerifiableCredential;
                for (let i = 0; i < vcs.length; i++) {
                    let vc = vcs[i];
                    await verifyVCJson(vc);
                }
            }
          }
          catch(error){
            console.log("error",error)
          }
      }

}

export async function challengeGenerate(req: express.Request,  res: express.Response) {
    console.log("reqdatachall",req.body)
}
