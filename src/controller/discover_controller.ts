import express from 'express';
const { DIGILOCKER_END_POINT, DIGILOCKER_RESPONSE_TYPE, DIGILOCKER_GRANT_TYPE, DIGILOCKER_CLIENT_ID, DIGILOCKER_REDIRECT_URI, DIGILOCKER_STATE, DIGILOCKER_CLIENT_SECRET, MNEMONIC } = process.env;
const digiLockerEndPoint = DIGILOCKER_END_POINT
import fetch from 'node-fetch';
import xml2js from 'xml2js';
import { generateVC, authorIdentity, fetchDid } from "../init";
import  aadhaarData  from '../schemas/aadhaar.json';
import  panData  from '../schemas/pan.json';
import { unescapeLeadingUnderscores } from 'typescript';
import { v4 as uuidv4 } from 'uuid';

const {
    WALLET_URL
  } = process.env;

export async function convertXMLToJson(xmlValue: string, document: string | String | undefined) {
    let personalInfo
    if(document ==="aadhaar"){
    const parser = new xml2js.Parser();
    parser.parseString(xmlValue, (err: any, result: object) => {
        if (err) {
            console.error(err);
        } else {
            const jsonStr = JSON.parse(JSON.stringify(result, null, 2));
            personalInfo = {
                name: jsonStr.Certificate.CertificateData[0].KycRes[0].UidData[0].Poi[0].$.name,
                dob: jsonStr.Certificate.CertificateData[0].KycRes[0].UidData[0].Poi[0].$.dob,
                gender: jsonStr.Certificate.CertificateData[0].KycRes[0].UidData[0].Poi[0].$.gender,
                mobile: "-",
                photo: `data:image/jpg;base64,${jsonStr.Certificate.CertificateData[0].KycRes[0].UidData[0].Pht[0]}`,
                location: `${jsonStr.Certificate.CertificateData[0].KycRes[0].UidData[0].Poa[0].$.dist} ${jsonStr.Certificate.CertificateData[0].KycRes[0].UidData[0].Poa[0].$.lm} ${jsonStr.Certificate.CertificateData[0].KycRes[0].UidData[0].Poa[0].$.loc} ${jsonStr.Certificate.CertificateData[0].KycRes[0].UidData[0].Poa[0].$.state} ${jsonStr.Certificate.CertificateData[0].KycRes[0].UidData[0].Poa[0].$.vtc}`
            }

        }
    });
}
else if(document ==="pan"){
    const parser = new xml2js.Parser();
    parser.parseString(xmlValue, (err: any, result: object) => {
        if (err) {
            console.error(err);
        } else {
            const jsonStr = JSON.parse(JSON.stringify(result, null, 2));
            personalInfo = {
                name: jsonStr.Certificate.IssuedTo[0].Person[0].$.name,
                dob: jsonStr.Certificate.IssuedTo[0].Person[0].$.dob,
                panNumber: jsonStr.Certificate.$.number,
            }

        }
    });
}
    return personalInfo
}

export async function discoverCreds(document: any, documentData: { access_token: any; }) {
    console.log(document,"brodrip");
    
    let xmlData:any
    const getAadhaarXML = `https://api.digitallocker.gov.in/public/oauth2/2/files/issued`
    const response = await fetch(getAadhaarXML, {
        method: 'get',
        headers: { 'Content-Type': 'application/xml', 'Authorization': `Bearer ${documentData.access_token}` }
    });
    const data = await response.json()
    if (document.doctype === "aadhaar") {
        const filterSelected = data?.items?.filter((itemsData: { doctype: string; }) => { return itemsData.doctype === "ADHAR" })
        if (filterSelected.length > 0) {
            const digiList = await fetch(`https://api.digitallocker.gov.in/public/oauth2/1/xml/${filterSelected[0].uri}`, {
                method: 'get',
                headers: { 'Content-Type': 'application/xml', 'Authorization': `Bearer ${documentData.access_token}` }
            })
            const xmlres = await digiList.text()
            xmlData = await convertXMLToJson(xmlres, document.doctype)
            return xmlData
        }
        else {
            return {
                error: "No aadhaar found, Please link aadhaar to digilocker",
                status: 404
            }
        }
    }
    if (document.doctype === "pan") {
        // const getAadhaarXML = `${digiLockerEndPoint}/3/xml/eaadhaar`
        const getAadhaarXML = `https://api.digitallocker.gov.in/public/oauth2/2/files/issued`
        const response = await fetch(getAadhaarXML, {
            method: 'get',
            headers: { 'Content-Type': 'application/xml', 'Authorization': `Bearer ${documentData.access_token}` }
        });
        // const data = await response.text()
        const data = await response.json()
        const filterSelected = data?.items?.filter((itemsData: { doctype: string; }) => { return itemsData.doctype === "PANCR" })
        if (filterSelected.length > 0) {
            const digiList = await fetch(`https://api.digitallocker.gov.in/public/oauth2/1/xml/${filterSelected[0].uri}`, {
                method: 'get',
                headers: { 'Content-Type': 'application/xml', 'Authorization': `Bearer ${documentData.access_token}` }
            })
            const xmlres = await digiList.text()
            xmlData = await convertXMLToJson(xmlres, document.doctype)

            return xmlData
        }
        else {
            return {
                error: "No pan card found, Please link pan card to digilocker",
                status: 404
            }
        }

    }
}


export async function requestDigilockerCredURL(req: express.Request, res: express.Response) {
    const responseType = DIGILOCKER_RESPONSE_TYPE
    const digiLockerRequest =
        `${digiLockerEndPoint}/1/authorize?response_type=${responseType}&grant_type=${DIGILOCKER_GRANT_TYPE}&client_id=${DIGILOCKER_CLIENT_ID}&redirect_uri=${DIGILOCKER_REDIRECT_URI}&state=${DIGILOCKER_STATE}`
    try {
        res.status(200).json({
            url: digiLockerRequest
        })
    }
    catch (error) {
        console.log('Error in creating DigiLocker Request', error);
    }
}

export async function agentCredIssue(req:any,res:any,discCred:any){
    const vc = discCred.details.documentTitle === "Pan" ?
    await generateVC(panData.schema, discCred) :
    await generateVC(aadhaarData.schema, discCred);
issueVcToWallet(req,res,vc,discCred)
}

const issueVcToWallet  = async (req:any, res: any,vc:any,discCred:any)=>{
    const { mnemonic: issuerMnemonic, document: issuerDid } =
    await fetchDid(authorIdentity,MNEMONIC as string);
    const uid = uuidv4()
    await fetch(
       `${WALLET_URL}/api/v1/message/${discCred.holderDid}`,
       {
           body:  JSON.stringify({
               id: uid,
               type: "document",
               fromDid: issuerDid.uri,
               toDid: discCred.holderDid,
               message: {
                   document: "document",
                   vc: vc,
               },
               details: {
                   documentTitle: discCred.details.documentTitle,
               },
           }),
           method: "POST",
           headers: {
               "Content-Type": "application/json",
           },
       }
   ).then((resdata: any) => {
       res.status(200).json({
           message: "Issued Successfully"
       })})
   .then(() => console.log("Saved to db from wallet"))
   .catch((error:any) => {
       console.error(error);
       return res.json({ result: "VC not issued" });
   });
 
}

export async function digiLockerAuth(req: express.Request, res: express.Response) {

    const bodyData = req.body
    const authBody = {
        code: bodyData.code,
        redirect_uri: DIGILOCKER_REDIRECT_URI,
        grant_type: DIGILOCKER_GRANT_TYPE,
        client_id: DIGILOCKER_CLIENT_ID,
        client_secret: DIGILOCKER_CLIENT_SECRET,
        state: DIGILOCKER_STATE
    }
    
    const urlAuth = `${digiLockerEndPoint}/1/token`

    fetch(urlAuth, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
        },
        body: JSON.stringify(authBody)
    })
        .then((data: any) => {
            
            if (data.status === 400) {
                
                data.json().then((result: any) => {
                    return res.status(400).json({
                        message: result
                    })
                })
            }
            if (data.status === 200) {
                console.log("inside 200 success");
                
                data.json().then(async (result: any) => {
                        const resultRes = await discoverCreds(bodyData, result)
                    console.log("resultres",resultRes)
                   // const vcData  = await generateVC(aadhaarData.schema, xmlData, document)
                        if (resultRes?.status===404) {
                            console.log("till 228 line");
                            
                            return res.status(404).json({
                                message: resultRes.error
                            })
                        }
                        else{
                            console.log(bodyData,"til 235 line");
                            
                            if(bodyData.doctype ==="pan"){
                                const discCred = {
                                    schemaId: bodyData.schemaId,
                                    registryId: bodyData.id,
                                    type: "document",
                                    property: resultRes,
                                    holderDid: bodyData.holderDid,
                                    details: {
                                        documentTitle: "Pan"
                                    }
                                }

                                agentCredIssue(req,res,discCred)
                            }
                            else if(bodyData.doctype ==="aadhaar"){
                                const discCred = {
                                    schemaId: bodyData.schemaId,
                                    registryId: bodyData.id,
                                    type: "document",
                                    property: resultRes,
                                    holderDid: bodyData.holderDid,
                                    details: {
                                        documentTitle: "Aadhaar"
                                    }
                                }
                                agentCredIssue(req,res,discCred)
                                // console.log("discCred", discCred)
                            }
                        }
    
                    
                   
                })
            }
        }
        )
        .catch((error: { message: any; }) => {
            console.log("the final errorrrrrrrrrr");
            
            console.log("error", error.message)
        })

}


