import { dataSource } from '../dbconfig';
import { Logs } from '../entity/Logs';

export async function logCredentialAccess(vcid:string, orgid: string, orgname: string): Promise<void> {
  try {
    const logRepo = dataSource.getRepository(Logs);

    const logEntry = new Logs();
    logEntry.orgid = orgid;
    logEntry.orgname = orgname;
    logEntry.vcid = vcid;

    const savedLog = await logRepo.save(logEntry);
    console.log("Log saved:", savedLog);
  } catch (err) {
    console.error("Failed to log credential access:", err);
  }
}
