import { Request, Response, NextFunction } from "express";
import tokens from "../orgs.json"; // Adjust path as needed
import { dataSource } from '../dbconfig';
import { Logs } from "../entity/Logs";

export async function verifyTokenMiddleware(req: Request, res: Response, next: NextFunction) {
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith("Bearer ")) {
        return res.status(401).json({ error: "Missing or invalid Authorization header" });
    }

    const token = authHeader.split(" ")[1];
    const matchedOrg = tokens.find(entry => entry.token === token);

    if (!matchedOrg) {
        return res.status(403).json({ error: "Unauthorized token" });
    }


    // Attach org info to the request object
    (req as any).orgname = matchedOrg.orgname;
    (req as any).orgid = matchedOrg.orgid;

    next();
}
