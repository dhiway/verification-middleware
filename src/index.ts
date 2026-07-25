import express from "express";
import cluster from "node:cluster";
import os from "node:os";
import bodyParser from "body-parser";
import fs from "fs";
import swaggerUi from "swagger-ui-express";
import multer from "multer";

import {
  verifyPresentation,
  verifyVC,
  verifyDocument,
  verifyHash,
} from "./controller/verification_controller";
import { createConnection } from "typeorm";
import { dataSource } from "./dbconfig";
import cors from "cors";
import { initCord } from "./init";
import { verifyTokenMiddleware } from "./middleware/verifytoken.middleware";
import { RedisStore } from 'connect-redis';

const app = express();
export const { PORT } = process.env;
const numCPUs = os.cpus().length;
app.use(bodyParser.json({ limit: "5mb" }));
app.use(express.json());

const storageMemory = multer.memoryStorage(); // Store files in memory
const uploadMemory = multer({
  storage: storageMemory,
  limits: { fileSize: 5 * 1024 * 1024 }, // Limit file size to 5 MB
});

const allowedOrigins = [
  "http://localhost:3000",
  "http://localhost:5500",
  "https://studio.dhiway.com",
  "https://markdemo.dhiway.com",
  "https://studiodemo.dhiway.com",
  "https://editor.swagger.io",
];

const allowedDomains = [
  "swagger.io",
  "localhost",
  "dhiway.com",
  "dway.io",
  "cord.network",
  "dhiway.net",
  "amplifyapp.com" /* For supporting quick hosting of UI */,
];

app.use(
  cors({
    origin: function (origin, callback) {
      if (!origin) return callback(null, true);
      let tmpOrigin = origin;

      if (origin.slice(-1) === "/") {
        tmpOrigin = origin.substring(0, origin.length - 1);
      }
      if (allowedOrigins.indexOf(tmpOrigin) === -1) {
        /* Check if we should allow star/asteric */
        const b = tmpOrigin.split("/")[2].split(".");
        const domain = `${b[b.length - 2]}.${b[b.length - 1]}`;
        if (allowedDomains.indexOf(domain) === -1) {
          console.log(tmpOrigin, domain);
          const msg = `The CORS policy for this site (${origin}) does not allow access from the specified Origin.`;
          return callback(new Error(msg), false);
        }
      }
      return callback(null, true);
    },
    optionsSuccessStatus: 200, // For legacy browser support
    credentials: true,
    preflightContinue: true,
    methods: ["GET", "PUT", "POST", "DELETE", "OPTIONS", "HEAD", "PATCH"],
    allowedHeaders: [
      "Content-Type",
      "X-UserId",
      "Accept",
      "Authorization",
      "user-agent",
      "Host",
      "X-Forwarded-For",
      "Upgrade",
      "Connection",
      "X-Content-Type-Options",
      "Content-Security-Policy",
      "X-Frame-Options",
      "Strict-Transport-Security",
    ],
  })
);
/*
let sessionStore = new RedisStore({
    client: client,
    prefix: 'verify:',
    ttl: 7 * 24 * 3600, // 7 days
});

const sess = session({
    secret: '58024c5bace1f971a28cf6b82d4ffb0617e751fe9e484530f724b3fa00aec',
    cookie: {
        maxAge: 7 * 24 * 60 * 60 * 1000, // 7 days in miliseconds
        secure: true,
        sameSite: 'none'
    },
    store: sessionStore,
    saveUninitialized: true,
    resave: true,
    rolling: true,
}) as unknown as express.RequestHandler;

app.use(sess);
*/
//app.set('trust proxy', 1);

if (cluster.isMaster) {
  console.log(`Primary ${process.pid} is running`);

  for (let i = 0; i < numCPUs; i++) {
    cluster.fork();
  }
  cluster.on("exit", (worker, code, signal) => {
    console.log(`worker ${worker.process.pid} died`);
    cluster.fork();
  });
} else {
  const verificationRouter = express.Router({ mergeParams: true });

  // ToDo:
  verificationRouter.post('/credentials/verify', verifyTokenMiddleware, async (req:any, res:any) => {
     return await verifyVC(req, res);
  })
  verificationRouter.post('/presentations/verify', verifyTokenMiddleware, async (req:any, res:any) => {
     return await verifyPresentation(req, res);
  })

  verificationRouter.post("/document/verify", async (req, res) => {
    return await verifyHash(req, res);
  });

  verificationRouter.post(
    "/document/verify-doc",
    uploadMemory.single("file") as unknown as express.RequestHandler,
    async (req, res) => {
      return await verifyDocument(req, res);
    }
  );

  app.use("/api/v1/verify", verificationRouter);
  app.use("", verificationRouter);

  async function main() {
    try {
      await dataSource.initialize();
      // initCord(null)
    } catch (error) {
      console.log("error: ", error);
    }

    app.listen(PORT, () => {
      console.log(`Dhiway gateway is running at http://localhost:${PORT}`);
    });
    // if (!issuerDid) {
    //   await setupDidAndIdentities();
    // }
  }

  main().catch((e) => console.log(e));
}
