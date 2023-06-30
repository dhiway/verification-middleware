import express from 'express';
const { DIGILOCKER_END_POINT, DIGILOCKER_RESPONSE_TYPE, DIGILOCKER_GRANT_TYPE, DIGILOCKER_CLIENT_ID, DIGILOCKER_REDIRECT_URI, DIGILOCKER_STATE, DIGILOCKER_CLIENT_SECRET } = process.env;
const digiLockerEndPoint = DIGILOCKER_END_POINT
import fetch from 'node-fetch';
import xml2js from 'xml2js';


export async function convertXMLToJson(xmlValue: string){
    const parser = new xml2js.Parser();
    parser.parseString(xmlValue, (err, result) => {
    if (err) {
        console.error(err);
    } else {
        // console.log(result.KycRes.UidData[0].Poi);
        const jsonStr = JSON.parse(JSON.stringify(result, null, 2));
        console.log("Poi",jsonStr.KycRes.UidData[0].Poi)
        console.log("Poa",jsonStr.KycRes.UidData[0].Poa)
        console.log("LData",jsonStr.KycRes.UidData[0].LData)
        console.log("photo",jsonStr.KycRes.UidData[0].Pht)
        const personalInfo = {
            name: jsonStr.KycRes.UidData[0].Poi[0].$.name,
            dob: jsonStr.KycRes.UidData[0].Poi[0].$.dob,
            gender: jsonStr.KycRes.UidData[0].Poi[0].$.gender,
            mobile: "-",
            photo: `data:image/jpg;base64,${jsonStr.KycRes.UidData[0].Pht[0]}`,
            location : `${jsonStr.KycRes.UidData[0].Poa[0].$.dist} ${jsonStr.KycRes.UidData[0].Poa[0].$.lm} ${jsonStr.KycRes.UidData[0].Poa[0].$.loc} ${jsonStr.KycRes.UidData[0].Poa[0].$.state} ${jsonStr.KycRes.UidData[0].Poa[0].$.vtc}`
        }
        console.log("personalInfo",personalInfo)
    }
    });
    
}
export async function discoverCreds(document:String, documentData: { access_token: any; }) {
    if (document === "aadhaar") {
        const getAadhaarXML = `${digiLockerEndPoint}/xml/eaadhaar`
        // const response = await fetch(getAadhaarXML);
        // console.log("endPointUrl", response)
        const response = await fetch(getAadhaarXML, {
            method: 'get',
            headers: { 'Content-Type': 'application/xml', 'Authorization': `Bearer ${documentData.access_token}` }
        });
        const data = await response.text()
        convertXMLToJson(data)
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

export async function digiLockerAuth(req: express.Request, res: express.Response) {
    const paramsData = req.params
    console.log("paramsData", paramsData)
    const authBody = {
        code: paramsData.code,
        redirect_uri: DIGILOCKER_REDIRECT_URI,
        grant_type: DIGILOCKER_GRANT_TYPE,
        client_id: DIGILOCKER_CLIENT_ID,
        client_secret: DIGILOCKER_CLIENT_SECRET,
        state: DIGILOCKER_STATE
    }
    console.log("authBody", authBody)
    const urlAuth = `${digiLockerEndPoint}/1/token`
    console.log('urlAuth', urlAuth)
    fetch(urlAuth, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
        },
        body: JSON.stringify(authBody)
    })
        .then((data) => {
            if (data.status === 400) {
                data.json().then((result) => {
                    return res.status(400).json({
                        message: result
                    })
                })
            }
            if (data.status === 200) {
                data.json().then((result) => {
                    discoverCreds("aadhaar", result)
                })
            }
        }
        )
        .catch((error) => {
            console.log("error", error.message)
        })

}



