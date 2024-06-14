import express from 'express';
import fetch from 'node-fetch';
import xml2js from 'xml2js';
import { generateVC, authorIdentity, fetchDid } from "../init";
import { v4 as uuidv4 } from 'uuid';
import * as Cord from '@cord.network/sdk';
import { base58Decode } from '@polkadot/util-crypto';

import { makeStatementsJsonLD, calculateVCHash } from '../utils/utils';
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
    if (proof.type === 'CordProof2024') {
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

        const verificationResult = await Cord.Statement.verifyAgainstProperties(
            obj.elementUri,
            obj.digest,
            obj.creatorUri,
            obj.spaceUri,
            obj.schemaUri,
        );
        console.log("verificationResult",verificationResult)
        if (!verificationResult.isValid) {
            throw 'Failed to verify CordProof2024';
        }
        console.log("verificationResult",verificationResult)
        /* all good, no throw */
    }
    if (proof.type === 'Ed25519Signature2020') {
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
        await Cord.Did.verifyDidSignature({
            message,
            signature: base58Decode(str),
            keyUri: obj.verificationMethod as unknown as Cord.DidResourceUri,
        });
        console.log("Ed25519Signature2020")
        /* all is good, no throw */
    }
    if (proof.type === 'CordSDRProof2024') {
        let obj = proof as unknown as CordSDRProof2024;

        /* make sure from whats is present in content, we get back the same content nonces */
        let subject = vc?.credentialSubject
            ? { ...vc.credentialSubject }
            : { id: 'dummy', '@context': 'dummy' };
        delete subject.id;
        delete subject['@context'];

        verifyDisclosedAttributes(
            subject,
            vc?.credentialSchema?.$id,
            obj.nonceMap,
            obj.hashes,
            Object.keys(subject),
        );
        console.log("CordSDRProof2024")
    }
}

export async function verifyVCJson(vc:any): Promise<void> {
    /* proof check */
    const proofs: any = vc.proof;
    if (!proofs.length) {
        let hashes =
            proofs.type === 'CordSDRProof2024' ? proofs.hashes : undefined;
        let credHash = calculateVCHash(vc, hashes);
        await verifyProofElement(vc.proof as VCProof, credHash, vc);
        return;
    }

    let credHash = calculateVCHash(vc, undefined);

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
        await verifyProofElement(obj, credHash, vc);
    }
    return;
}
export async function verifyVC(req: express.Request,  res: express.Response) {
    console.log("reqdata",req.body)
    const vcJson = {
        '@context': [
          'https://www.w3.org/2018/credentials/v1',
          'https://cord.network/2023/cred/v1'
        ],
        type: [ 'VerifiableCredential' ],
        issuer: 'did:cord:3v1uTLZo8X6HYr9pFkZHMXQSLbTCWuAdHDpfaCQdFwD1ebCH',
        issuanceDate: '2024-06-13T11:21:48.056Z',
        credentialSubject: {
          name: 'Alice',
          age: 29,
          id: 'did:cord:3wfMU1akNHKRPPNCpvD9kNuJ1fhce9Vy4bqTArcGGL3ZUsXx',
          country: 'India',
          address: { street: 'a', pin: 54032, location: { state: 'karnataka' } },
          '@context': {
            vocab: 'schema:cord:s31ghfruu59nRnBP6e3ERQEwSgYXwaTYtaRETqeH7CByhF5qr#'
          }
        },
        validFrom: '2024-06-13T11:21:48.056Z',
        validUntil: '2025-06-13T11:21:48.056Z',
        metadata: { evidence: undefined, template: undefined, label: undefined },
        credentialSchema: {
          '$id': 'schema:cord:s31ghfruu59nRnBP6e3ERQEwSgYXwaTYtaRETqeH7CByhF5qr',
          '$schema': 'http://cord.network/draft-01/schema#',
          '$metadata': { version: '1.0.0', slug: 'test-demo-schema', discoverable: true },
          title: 'Test Demo Schema v3:775d239b-402c-4dba-9aa0-c2bc3efc3910',
          description: 'Test Demo Schema',
          properties: {
            name: { type: 'string' },
            age: { type: 'integer' },
            id: { type: 'string' },
            country: { type: 'string' },
            address: {
              type: 'object',
              properties: {
                street: { type: 'string' },
                pin: { type: 'integer' },
                location: {
                  type: 'object',
                  properties: { state: { type: 'string' }, country: { type: 'string' } }
                }
              }
            }
          },
          type: 'object',
          additionalProperties: false
        },
        genesisHash: '0x79b1aebf4af404cda6f4ad6214ec4e7bab53da22631d0175020af1f724bd3691',
        credentialHash: '0xa54ab12a26b25e3e1e183f23b7401283e2e5f76826d07db4baccf9ad6f453272',
        id: 'stmt:cord:s3fwTByQusDJ2bJawjsM9wDoQJp1gYELaQMdEmrz9xSANU41V',
        proof: [
          {
            type: 'Ed25519Signature2020',
            created: 'Thu Jun 13 2024 16:51:48 GMT+0530 (India Standard Time)',
            proofPurpose: 'ed25519',
            verificationMethod: 'did:cord:3v1uTLZo8X6HYr9pFkZHMXQSLbTCWuAdHDpfaCQdFwD1ebCH#0x71cb3292bd66b285028f8454e60214c18a57ac04dc42c50b3c85041786d042bf',
            proofValue: 'z22p98LN6YCpvjNqTGc74qSQHRnFKvdV31QyuMDn12gPuMJhcWXeyfnY6DpYYTsApNjXQNk1i8iPm1WtdawAF84uy',
            challenge: undefined
          },
          {
            type: 'CordProof2024',
            elementUri: 'stmt:cord:s3fwTByQusDJ2bJawjsM9wDoQJp1gYELaQMdEmrz9xSANU41V:a54ab12a26b25e3e1e183f23b7401283e2e5f76826d07db4baccf9ad6f453272',
            spaceUri: 'space:cord:c32BVBT6QtBeeC99UUB7ffrRUBo3Cuwg8c2XtKp4kbc5jAdA1',
            schemaUri: 'schema:cord:s31ghfruu59nRnBP6e3ERQEwSgYXwaTYtaRETqeH7CByhF5qr',
            creatorUri: 'did:cord:3v1uTLZo8X6HYr9pFkZHMXQSLbTCWuAdHDpfaCQdFwD1ebCH',
            digest: '0xa54ab12a26b25e3e1e183f23b7401283e2e5f76826d07db4baccf9ad6f453272',
            identifier: 'stmt:cord:s3fwTByQusDJ2bJawjsM9wDoQJp1gYELaQMdEmrz9xSANU41V'
          },
          {
            type: 'CordSDRProof2024',
            defaultDigest: '0xd72fd58d533e2f4c17a9a92a38041f88e3c14272cb3d451ba2f0a48992c0ba7c',
            hashes: [
              '0x100c8c0dc20aebcc1026aac25f9498c70e6a097314ce8f1cbb66d886c8e78056',
              '0x1225f679ffbbf9c41c9fcf9d5660e254c5c7a4743ff8a028c864e38cdc7db78d',
              '0x5323e0efb42b317e1bf428c970a0be7d4b3ba4f64206b422790044468c2f22b3',
              '0xa32a786ad26f7f71f4e73a03c8237e8ad269f559fcc6c9ff156b699ec8798859',
              '0xaf54953bee3d82229fe8ad950ac6ceabe097549d6c489595866dc52f1da75006',
              '0xc8096b4e3dd54939896c38ce174596adc06e875f743661b17535b4ad4fcfe7e2',
              '0xc9ff20185d3ef8662c6c9a7354d0ef416ea7811dfac7fd131a8aeb8405976912',
              '0xdd687e11f14c36010578fbe7254828c266810983265b7a7d176d777652f2be64',
              '0xf418a2c10245e98fdea4f142d5446a2816a32445fc7686d205bc55fd70889720'
            ],
            nonceMap: {
              '0x6f5d05962f118e3ea8b4167c7da4515d1d1325c82d29a237915050315889a24c': '3eb15f42-d647-4f1b-9104-1b6df8569b8c',
              '0x57e375b7d57483abb65907f82e60cd495bf479c3daadc936c5e0574faf70c304': 'b1c97da7-9849-46a5-8fe7-8705642c14e0',
              '0xbbfafc334ee9a53bf5bfdeb11275df87b869e21587fd5957dc4e9c61282e9ae8': 'f4385c19-7070-4d9e-a01c-d7eb7be37946',
              '0x10c798362bc70a400f27aa96d4b0542f5783a01fb7f6de83971f0161d6841ea9': '63aaa6db-5276-424a-aff4-104267918e4a',
              '0x9dbcf5ef9f8f022f93e20d6dc208ccd1a38e12ce888cc1301d7d7ba1382fa424': '681848bf-fc56-408a-990c-bed873769a55',
              '0xd5a96c82c491afa42d668f12c6b07a797618b9ef83276cc700c5f87e1598804f': 'e49ef89b-5bdd-4bd8-900c-7543ab9c3211',
              '0x4fcea106d9a1a5df5f1bb9ba8e9fbf5fdca1a44c7535da2fa150747eef67b6b1': '78e37354-821c-4edd-8133-c27f628588ef',
              '0x970c13bef09617a4bb98ccc3c4b7e0add22066fc772d01015ac94d2538fa2417': 'e2ee5ef4-168d-41e3-a27f-5a61dc5816ff',
              '0x1192c5a6f4b57142d65c33cb4e264b5b10e71d8b5f7aa82e626304d191860f41': 'ec3a94fe-3eff-40a8-ba4b-129305a3c6e5'
            }
          }
        ]
      }
      await verifyVCJson(vcJson)
}

export async function verifyPresentation(req: express.Request,  res: express.Response) {
    console.log("reqdatapres",req.body)
}

export async function challengeGenerate(req: express.Request,  res: express.Response) {
    console.log("reqdatachall",req.body)
}