import express from "express";
import fetch from "node-fetch";
import xml2js from "xml2js";
import { v4 as uuidv4 } from "uuid";
import * as Cord from "@cord.network/sdk";
import { base58Decode } from '@polkadot/util-crypto';

import tokens from "../orgs.json";

const { CORD_WSS_URL } = process.env;
import {
    makeStatementsJsonLD,
    calculateVCHash,
    networkConnection,
    createHashfrmBuffer,
    getEntriesByTxHash,
} from "../utils/utils";
import {
    VerifiableCredential,
    VerifiablePresentation,
    IContents,
    VCProof,
    ED25519Proof,
    CordSDRProof2025,
    CordProof2025,
    Warning,
    CustomError,
} from "../types";
import { logCredentialAccess } from "../utils/logcredential";

export function verifyDisclosedAttributes(
    content: IContents,
    schemaId: string | undefined,
    nonceMap: Record<string, string>,
    hashes: string[],
    attributes?: string[]
): void {
 //    const statements = makeStatementsJsonLD(content, schemaId);
     const statements = makeStatementsJsonLD(content, undefined);

    let filteredStatements = statements;
    if (attributes && attributes.length) {
        filteredStatements = Cord.Utils.DataUtils.filterStatements(
            statements,
            attributes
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
                    new Cord.Utils.SDKErrors.NoProofForStatementError(statement)
                );
                return { ...status, verified: false };
            }
            // check if the hash is whitelisted in the proof
            if (!hashes.includes(saltedHash)) {
                status.errors.push(
                    new Cord.Utils.SDKErrors.InvalidProofForStatementError(statement)
                );
                return { ...status, verified: false };
            }
            return status;
        },
        { verified: true, errors: [] }
    );
    console.log("verified?? ", verified);
    if (verified !== true) {
        throw new Cord.Utils.SDKErrors.ContentUnverifiableError(
            "One or more statements in the content could not be verified",
            { cause: errors }
        );
    }
}

function beforeHash(str: any) {
    if (!str || (typeof str !== 'string'))
	return ''
    const response = str.match(/^[^#]*/);
    return response ? response[0] : '';
}

export async function verifyProofElement(
    proof: VCProof,
    credHash: string | Cord.HexString | undefined,
    vc: VerifiableCredential | undefined,
    genesisHash: string | undefined
) {
    let cordProof2025Result;
    let ed25519Signature2020;
    let CordSDRProof2025;
    if (proof.type === "CordProof2025") {
        if (!genesisHash)
            throw new CustomError("No genesis hash found", "CordProof2025");
        await networkConnection(genesisHash);
        /* verify the proof */
        let obj = proof as unknown as CordProof2025;
        const api = Cord.ConfigService.get('api');
        let digest = obj.digest ?? obj.tx_hash;
        if (digest !== credHash) {
            throw new CustomError("credential Digest mismatch", "CordProof2025");
        }
        try {
            /* we need to convert the digest to doken first */
            const doken = await api.query.entry.hashToIdentifier(digest, obj.registryId);
            if (doken.toHuman()) {
                /* VC is valid, and present, now check the status */
                cordProof2025Result = await api.query.entry.registryEntries(doken.toHuman() as unknown as string);
            }
        } catch {
            throw new CustomError(
                "Failed to verifyAgainstProperties",
                "CordProof2025"
            );
        }
        if (!cordProof2025Result) {
            throw new CustomError("Failed to verify CordProof2025", "CordProof2025");
        }
	/* TODO: this needs to add more tests */
	let object = cordProof2025Result.toHuman() as unknown as Object;
        return (cordProof2025Result = {
            ...object,
            isValid: true,
            type: "CordProof2025",
        });
    }
    if (proof.type === 'Ed25519Signature2020') {
        let obj = proof as unknown as ED25519Proof;
        let signature: any = obj.proofValue;
        /* this 'z' is from digitalbazaar/ed25519signature2020 project */
        /* TODO: use the above package to verify the proof */
        if (signature && signature[0] !== 'z') {
            throw new CustomError('proofValue not formated properly. Please refer to the standard','Ed25519Signature2020');
        }
        let str = signature.substr(1, signature.length);
        /* lets convert it to uint8array, and send to verification */
        let message = obj.challenge ?? credHash;
        if (!message)
            throw new CustomError('the challenge/digest passed for verification is invalid','Ed25519Signature2020');
        if (obj.verificationMethod) {
            let profileId = obj.verificationMethod.replace('did:cord:', '');
            if (obj.verificationMethod.startsWith('did:web')) {
                let did = obj.verificationMethod.replace('did:web:did.myn.social:', '');
                profileId = beforeHash(did);
	    console.log(profileId, obj.verificationMethod, did);
            }
            let profileMetadata;
            try {
		/* we need did resolver, without chain, if its did:web */
		if (!genesisHash)
		    throw new CustomError("No genesis hash found", "Ed25519Signature2020");
	    	await networkConnection(genesisHash);
		const api = await Cord.ConfigService.get('api');
                profileMetadata = await Cord.Utils.DidResolver.queryProfiles(profileId.toString(), api);

                if (!profileMetadata?.latestKey) {
                    throw new Error(`Profile's latestKey is missing for profileId: ${profileId}`);
                }
            } catch (error) {
                throw new Error(`Failed to query profile ${profileId}: ${error instanceof Error ? error.message : String(error)}`);
            }
            try {
                Cord.Utils.Crypto.verify(message, base58Decode(str), profileMetadata.latestKey);
            } catch (error) {
                throw new Error(`Failed to verify signature for Profile did:cord:${profileId} ${error instanceof Error ? error.message : String(error)}`);
            }
        }
        ed25519Signature2020 = {
            isValid: true,
            message: "Signature provided are valid",
            type: "Ed25519Signature2020"
        }
        return ed25519Signature2020
        /* all is good, no throw */
    }
    if (proof.type === "CordSDRProof2025") {
        if (!genesisHash)
            throw new CustomError("No genesis hash found", "CordSDRProof2025");
        try {
            await networkConnection(genesisHash);
            let obj = proof as unknown as CordSDRProof2025;

            /* make sure from whats is present in content, we get back the same content nonces */
            let subject = vc?.credentialSubject
                ? { ...vc.credentialSubject }
                : { id: "dummy", "@context": "dummy" };
	    delete subject.id;
            /*
            if (subject['@context']) delete subject["@context"];
*/
            CordSDRProof2025 = await verifyDisclosedAttributes(
                subject,
                vc?.credentialSchema?.$id,
                obj.nonceMap,
                obj.hashes,
                Object.keys(subject)
            );
        } catch (e) {
		console.log(e);
            throw new CustomError(
                "Error verifyDisclosedAttributes",
                "CordSDRProof2024"
            );
        }
        return (CordSDRProof2025 = {
            isValid: true,
            type: "CordSDRProof2025",
        });
    }
}

export async function verifyVCJson(vc: any, isPresentation: boolean): Promise<{
    error: [] | any;
    checks: [] | any;
    warnings: [] | any;
    credential: VerifiableCredential;
}> {
    /* proof check */
    const results: any = [];
    const errorarray: any = [];
    const warningarray: any = [];
    const proofs: any = vc.proof;
    let genesisHash;
    let credHash;
    let origHash;

    /* digest may change depending on if its SDR based VC or simple VC */
    for (let i = 0; i < proofs.length; i++) {
        let obj = proofs[i];
        if (!obj) continue;
        if (obj.type === "CordSDRProof2025") {
    	    credHash = calculateVCHash(vc, obj.hashes);
	    /* below is getting added into the CredSubject in this section in cord.js vc-export */
	    delete vc.credentialSubject['@context'];
    	    origHash = obj.defaultDigest;
        }
        if (obj.type === "CordProof2025") {
            genesisHash = obj.genesisHash;
        }
    }
    if (origHash) {
        const hash = calculateVCHash(vc, undefined);
        if (!isPresentation && (origHash !== hash)) {
	    console.log("FAIL: ", origHash, hash);
            errorarray.push({
                isValid: false,
                message: 'Calcuated Hash is mismatch from the original Content, possible Tampering',
                type: 'CordProof2025'
            });
	}
	if (!credHash) credHash = hash;
    }

    /* assumption is one is getting the vc with proof here */
    // let identifier = vc.id;

    for (let i = 0; i < proofs.length; i++) {
        let obj = proofs[i];
        if (!obj) continue;
        try {
            const dataProof = await verifyProofElement(obj, credHash, vc, genesisHash);
            results.push(dataProof);
        } catch (error: unknown) {
            if (error instanceof Warning) {
                // Handle warnings
                warningarray.push({
                    isValid: false,
                    message: error.message,
                    type: error.type,
                });
            } else if (error instanceof CustomError) {
                // Handle regular errors
                errorarray.push({
                    isValid: false,
                    message: error.message,
                    type: error.type,
                });
            } else {
                // Handle unknown errors
                errorarray.push({
                    isValid: false,
                    message: String(error),
                    type: "UnknownError",
                });
            }
        }
    }
    return {
        error: errorarray,
        warnings: warningarray,
        checks: results,
        credential: vc,
    };
}

export async function verifyVC(req: express.Request, res: express.Response) {
    const vcJson = req?.body;

    if (vcJson?.type?.[0] !== "VerifiableCredential") {
        return res
            .status(400)
            .json({ error: "Invalid input! Not a valid Verifiable Credential" });
    }

    const vcId = vcJson.id;

    try {
        const verificationResponse = await verifyVCJson(vcJson, false);

        // Get orgid and orgname from request (attached by middleware)
        const orgId = (req as any).orgid;
        const orgName = (req as any).orgname;

        await logCredentialAccess(vcId, orgId, orgName);

        return res.status(200).json(verificationResponse);
    } catch (error: any) {
        return res.status(400).json({
            error:
            error.message || "An error occurred while verifying the credential",
        });
    }
}

export async function verifyPresentation(
    req: express.Request,
    res: express.Response
) {
    const vpJson = req?.body;
    const errorarray: any = [];
    const warningarray: any = [];
    const checksarray: any = [];
    if (!vpJson) {
        return res
        .status(400)
        .json({ payload: "No payload" });
    }
    
    if (vpJson.type[0] !== "VerifiablePresentation")
        return res
        .status(400)
        .json({ payload: "Not a valid Verifiable Presentation" });
    const vpId = vpJson.id;

    /* check if the VP is signed by the right key */
    if (!vpJson.proof) {
        return res
        .status(400)
        .json({ payload: "No 'proof' Verifiable Presentation" });
    }
    try {
        const dataProof = await verifyProofElement(vpJson.proof, undefined, undefined, undefined);
        checksarray.push(dataProof);
    } catch (error: unknown) {
        if (error instanceof Warning) {
            // Handle warnings
            warningarray.push({
                isValid: false,
                message: error.message,
                type: error.type,
            });
        } else if (error instanceof CustomError) {
            // Handle regular errors
            errorarray.push({
                isValid: false,
                message: error.message,
                type: error.type,
            });
        } else {
            // Handle unknown errors
            errorarray.push({
                isValid: false,
                message: String(error),
                type: "UnknownError",
            });
        }
    }

    let vcs = vpJson.VerifiableCredential;
    try {
        for (let i = 0; i < vcs.length; i++) {
            let vc = vcs[i];
            const verifyVcJson = await verifyVCJson(vc, true);
            if (verifyVcJson.error.length !== 0) {
                errorarray.push(verifyVcJson.error);
            }
            if (verifyVcJson.warnings.length !== 0) {
                warningarray.push(verifyVcJson.warnings);
            }
            checksarray.push(verifyVcJson.checks);
        }
        const orgId = (req as any).orgid;
        const orgName = (req as any).orgname;

        await logCredentialAccess(vpId, orgId, orgName);
        return res.status(200).json({
            error: errorarray,
            warning: warningarray,
            checks: checksarray,
            presentation: vpJson,
        });
    } catch (error: any) {
        res.status(400).json({
            payload: error.message ? error.message : error,
        });
    }
}

export async function verifyHash(req: express.Request, res: express.Response) {
    const fileHash = req?.body.filehash;
    if (!fileHash) {
        return res.status(400).json({ err: "No file uploaded" });
    }
    try {
        console.log("file hash",fileHash)
        if (fileHash) {
            Cord.ConfigService.set({ submitTxResolveOn: Cord.Chain.IS_IN_BLOCK });
            await Cord.connect(CORD_WSS_URL ?? "ws://localhost:9944");

            const api = Cord.ConfigService.get("api");
            const entry = await getEntriesByTxHash(api, fileHash);
            console.log("entry :",entry)
            if (entry.length > 0 && entry[0].registry_entry_id) {
                const isStored = await Cord.Entry.isRegistryEntryStored(
                    entry[0].registry_entry_id
                );
                if (isStored) {
                    const entry_details = await Cord.Entry.getDetailsfromChain(
                        entry[0].registry_entry_id
                    );
                    if (entry_details?.revoked === true) {
                        Cord.disconnect();
                        return res.status(400).json({ err: "Entry has been revoked" });
                    } else {
                        Cord.disconnect();
                        return res
                            .status(200)
                            .json({ message: "Entry is valid", data: entry_details });
                    }
                }
            } else {
                Cord.disconnect();
                return res.status(400).json({ err: "Not anchored on chain" });
            }
        }
    } catch (error: any) {
        return res.status(400).json({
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
        return res.status(404).json({ message: "File not uploaded", data: null });
    }
    const fileHash = await createHashfrmBuffer(file.buffer);
    try {
        if (fileHash) {
            Cord.ConfigService.set({ submitTxResolveOn: Cord.Chain.IS_IN_BLOCK });
            await Cord.connect(CORD_WSS_URL ?? "ws://localhost:9944");

            const api = Cord.ConfigService.get("api");
            const entry = await getEntriesByTxHash(api, fileHash);
            if (entry.length > 0 && entry[0].registry_entry_id) {
                const isStored = await Cord.Entry.isRegistryEntryStored(
                    entry[0].registry_entry_id
                );
                if (isStored) {
                    const entry_details = await Cord.Entry.getDetailsfromChain(
                        entry[0].registry_entry_id
                    );
                    if (entry_details?.revoked === true) {
                        Cord.disconnect();
                        return res.status(400).json({ err: "Entry has been revoked" });
                    } else {
                        Cord.disconnect();
                        return res
                            .status(200)
                            .json({ message: "Entry is valid", data: entry_details });
                    }
                }
            } else {
                Cord.disconnect();
                return res.status(400).json({ err: "Not anchored on chain" });
            }
        }
    } catch (error: any) {
        res.status(400).json({
            message: error.message ? error.message : error,
            data: null,
        });
    }
}
