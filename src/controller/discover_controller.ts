import express from 'express';
const { DIGILOCKER_END_POINT, DIGILOCKER_RESPONSE_TYPE, DIGILOCKER_GRANT_TYPE, DIGILOCKER_CLIENT_ID, DIGILOCKER_REDIRECT_URI, DIGILOCKER_STATE, DIGILOCKER_CLIENT_SECRET } = process.env;
const digiLockerEndPoint = DIGILOCKER_END_POINT
import fetch from 'node-fetch';
import xml2js from 'xml2js';


export async function convertXMLToJson(xmlValue: string) {
    const parser = new xml2js.Parser();
    let personalInfo
    parser.parseString(xmlValue, (err: any, result: object) => {
        if (err) {
            console.error(err);
        } else {
            const jsonStr = JSON.parse(JSON.stringify(result, null, 2));
            console.log("jsonStr", jsonStr.Certificate.CertificateData[0].KycRes[0].UidData[0].Poa[0].$)
            console.log("jsonStrdata", jsonStr.Certificate.CertificateData[0].KycRes[0].UidData[0].Poi[0].$)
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
    console.log("personalInfodata", personalInfo)
    return personalInfo
}

export async function discoverCreds(document: String, documentData: { access_token: any; }) {
    console.log("documentData", documentData)
    let xmlData
    if (document === "aadhaar") {
        const getAadhaarXML = `${digiLockerEndPoint}/3/xml/eaadhaar`
        const response = await fetch(getAadhaarXML, {
            method: 'get',
            headers: { 'Content-Type': 'application/xml', 'Authorization': `Bearer ${documentData.access_token}` }
        });
        console.log("responsedata", response.status)
        const data = await response.text()
        if (response.status === 404) {
            return {
                error: data,
                status: response.status
            }
        }
        else {
            console.log('xmlres', data)
            xmlData = await convertXMLToJson(data)
            console.log('xmlData', xmlData)
            return xmlData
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

// export async function digiLockerAuth(req: express.Request, res: express.Response) {
//     const bodydata = req.body
//     console.log("bodydata", bodydata)
//     const authBody = {
//         code: bodydata.code,
//         redirect_uri: DIGILOCKER_REDIRECT_URI,
//         grant_type: DIGILOCKER_GRANT_TYPE,
//         client_id: DIGILOCKER_CLIENT_ID,
//         client_secret: DIGILOCKER_CLIENT_SECRET,
//         state: DIGILOCKER_STATE
//     }
//     console.log("authBody", authBody)
//     const urlAuth = `${digiLockerEndPoint}/1/token`
//     console.log('urlAuth', urlAuth)
//     fetch(urlAuth, {
//         method: 'POST',
//         headers: {
//             'Content-Type': 'application/json',
//         },
//         body: JSON.stringify(authBody)
//     })
//         .then((data) => {
//             if (data.status === 400) {
//                 data.json().then((result) => {
//                     return res.status(400).json({
//                         message: result
//                     })
//                 })
//             }
//             if (data.status === 200) {
//                 data.json().then((result) => {
//                     discoverCreds("aadhaar", result)
//                 })
//             }
//         }
//         )
//         .catch((error) => {
//             console.log("error", error.message)
//         })

// }

export async function digiLockerAuth(req: express.Request, res: express.Response) {
    const bodyData = req.body
    console.log("bodyData", bodyData)
    // console.log("paramsData", paramsData)
    const authBody = {
        code: bodyData.code,
        redirect_uri: DIGILOCKER_REDIRECT_URI,
        grant_type: DIGILOCKER_GRANT_TYPE,
        client_id: DIGILOCKER_CLIENT_ID,
        client_secret: DIGILOCKER_CLIENT_SECRET,
        state: DIGILOCKER_STATE
    }
    console.log("authBody", authBody)
    console.log("digiLockerEndPoint", digiLockerEndPoint)
    // console.log("authBody", authBody)
    const urlAuth = `${digiLockerEndPoint}/1/token`
    // console.log('urlAuth', urlAuth)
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
                data.json().then((result: any) => {
                    console.log("result", result)
                    const resultRes = discoverCreds("aadhaar", result)

                    console.log("resultRes", resultRes)
                    resultRes.then((issuedData) => {
                        console.log("issuedData", issuedData?.status)
                        const parseMessage = issuedData?.status
                        if (issuedData?.status === 404) {
                            res.status(404).json({
                                message: issuedData.error
                            })
                        }
                        else {
                            console.log("bodyDatanew",bodyData)
                            const discCred = {
                                schemaId: bodyData.schemaId,
                                registryId: bodyData.id,
                                type: "document",
                                property: issuedData,
                                holderDid: bodyData.holderDid,
                                details: {
                                    documentTitle: "Aadhaar"
                                }
                            }
                            console.log("discCred", discCred)
                            fetch('https://agent.dev.demo.dhiway.com/api/v1/cred', {
                                method: 'POST',
                                headers: {
                                    'Content-Type': 'application/json',
                                },
                                body: JSON.stringify(discCred)
                            })
                                .then((resdata: any) => {
                                    console.log("resdata", resdata)
                                    res.status(200).json({
                                        message: "Issued Successfully"
                                    })
                                }).catch((err) => {
                                    console.log("err", err)
                                    res.status(400).json({
                                        message: "Something went wrong, Try again after sometime"
                                    })
                                });
                        }

                    })
                    // res.status(200).json({
                    //     message: "Success"
                    // }) 
                })
            }
        }
        )
        .catch((error) => {
            console.log("error", error.message)
        })

}


