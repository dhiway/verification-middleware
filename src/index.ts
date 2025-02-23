import express from "express";
import cluster from 'node:cluster';
import os from 'node:os';
import bodyParser from "body-parser";
import fs from 'fs';
import swaggerUi from 'swagger-ui-express';
import multer from "multer";

import {verifyPresentation,verifyVC,challengeGenerate, verifyDocument} from './controller/verification_controller';
import { createConnection } from "typeorm";
import { dbConfig } from "./dbconfig";
import cors from 'cors';
import { initCord } from "./init";

const app = express();
export const { PORT } = process.env;
const numCPUs = os.cpus().length;
app.use(bodyParser.json({ limit: "5mb" }));
app.use(express.json());

const allowedOrigins = [
  'http://localhost:3000',
  'http://localhost:5001',
  'http://localhost:5108',
  'https://studio.dhiway.com',
  'https://markdemo.dhiway.com',
  'https://studiodemo.dhiway.com',
];


const allowedDomains = [
  'localhost',
  'dhiway.com',
  'dway.io',
  'cord.network',
  'amplifyapp.com' /* For supporting quick hosting of UI */,
];

app.use(
  cors({
      origin: function (origin, callback) {
          if (!origin) return callback(null, true);
          let tmpOrigin = origin;

          if (origin.slice(-1) === '/') {
              tmpOrigin = origin.substring(0, origin.length - 1);
          }
          if (allowedOrigins.indexOf(tmpOrigin) === -1) {
              /* Check if we should allow star/asteric */
              const b = tmpOrigin.split('/')[2].split('.');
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
      methods: ['GET', 'PUT', 'POST', 'DELETE', 'OPTIONS', 'HEAD', 'PATCH'],
      allowedHeaders: [
          'Content-Type',
          'X-UserId',
          'Accept',
          'Authorization',
          'user-agent',
          'Host',
          'X-Forwarded-For',
          'Upgrade',
          'Connection',
          'X-Content-Type-Options',
          'Content-Security-Policy',
          'X-Frame-Options',
          'Strict-Transport-Security',
      ],
  })
);

if (cluster.isMaster) {
  console.log(`Primary ${process.pid} is running`);

  for (let i = 0; i < numCPUs; i++) {
    cluster.fork();
  }
  cluster.on('exit', (worker, code, signal) => {
    console.log(`worker ${worker.process.pid} died`);
    cluster.fork();
  });
} else {
const verificationRouter = express.Router({ mergeParams: true });
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 3 * 1024 * 1024 }, // 3MB limit
});


verificationRouter.post('/credentials/verify', async (req:any, res:any) => {
  return await verifyVC(req, res);
})
verificationRouter.post('/presentations/verify', async (req:any, res:any) => {
  return await verifyPresentation(req, res);
})

verificationRouter.post('/challenges', async (req:any, res:any) => {
  return await challengeGenerate(req, res);
})

verificationRouter.post('/document/verify', upload.single("file"), async (req, res) => {
  return await verifyDocument(req, res);
});


const openApiDocumentation = JSON.parse(
  fs.readFileSync('./apis.json').toString()
);

app.use('/docs', swaggerUi.serve, swaggerUi.setup(openApiDocumentation));
app.use('', verificationRouter);
app.use((err: any, req: express.Request, res: express.Response, next: express.NextFunction) => {
  if (err instanceof multer.MulterError) {
    if (err.code === "LIMIT_FILE_SIZE") {
      return res.status(400).json({ err: "❌ File size exceeds 3MB limit!" });
    }
  }
  next(err);
});



async function main() {
  try {
    await createConnection(dbConfig);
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