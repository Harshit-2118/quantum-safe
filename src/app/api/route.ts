import { createUploadHandler } from "@/lib/web-upload-admission";
import { scanAdmittedUpload } from "@/lib/web-upload-scan";

/** Standard Web Request/Response handler; no proxy limits are assumed. */
export const POST = createUploadHandler(scanAdmittedUpload);
