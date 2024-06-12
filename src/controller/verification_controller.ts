import express from 'express';
import fetch from 'node-fetch';
import xml2js from 'xml2js';
import { generateVC, authorIdentity, fetchDid } from "../init";
import { v4 as uuidv4 } from 'uuid';

export async function verifyVC(req: express.Request,  res: express.Response) {
    console.log("reqdata",req.body)
}

export async function verifyPresentation(req: express.Request,  res: express.Response) {
    console.log("reqdatapres",req.body)
}

export async function challengeGenerate(req: express.Request,  res: express.Response) {
    console.log("reqdatachall",req.body)
}