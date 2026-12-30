/** What both client entries export besides the client functions. */
export { base64url, fromBase64url, requestData } from "./bytes";
export {
  AttestKeyError,
  DEFAULT_SCOPE,
  type AttestClient,
  type ScopeOptions,
  type Unsupported,
  type UnsupportedReason,
} from "./client";
export type * from "./types";
