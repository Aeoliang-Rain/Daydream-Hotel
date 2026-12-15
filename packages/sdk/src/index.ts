export const SDK_VERSION = "2.0.0";
export const PROTOCOL_VERSION = 2;

export {
  DaydreamError,
  isDaydreamError,
  type DaydreamErrorOptions,
  type GuestErrorCode,
  type GuestErrorDetails,
  type GuestErrorIssue,
} from "./errors.js";

export type {
  ComputeProgressEvent,
  DeclaredEndpoint,
  FormFactor,
  GuestAppInfo,
  GuestEnvSnapshot,
  GuestLaunchContext,
  GuestSafeArea,
} from "./runtime.js";

export { env } from "./env.js";
export { user } from "./user.js";
export { members } from "./members.js";
export {
  kv,
  type KvDeleteOptions,
  type KvGetOptions,
  type KvListOptions,
  type KvListResult,
  type KvSetOptions,
  type KvValue,
} from "./kv.js";
export {
  collection,
  type CollectionBatchResult,
  type CollectionBatchResultItem,
  type CollectionCountOptions,
  type CollectionCreateOptions,
  type CollectionFilter,
  type CollectionHandle,
  type CollectionListOptions,
  type CollectionListRecords,
  type CollectionRecord,
  type CollectionUpdateOptions,
} from "./collection.js";
export {
  files,
  type FilePickOptions,
  type FilesApi,
} from "./files.js";
export { social, type AnnounceOptions } from "./social.js";
export {
  host,
  type HostCapsuleOptions,
  type HostClipboard,
  type HostConfirmOptions,
} from "./host-control.js";
export {
  net,
  type NetAccessStatus,
  type NetApi,
  type NetHeaders,
  type NetMethod,
  type NetRequestInit,
  type NetResponse,
} from "./net.js";
export {
  compute,
  type ComputeAccessStatus,
  type ComputeApi,
  type ComputeOutput,
  type ComputeProgress,
  type ComputeResult,
  type ComputeRun,
  type ComputeRunOptions,
} from "./compute.js";
export type {
  ActivityEventDto,
  CollectionAccessPolicy,
  CollectionBatchOperation,
  CollectionEvent,
  CollectionOrder,
  CollectionOrderBy,
  CollectionPatchMode,
  CollectionRecordDto,
  CollectionSortType,
  ConsentDecision,
  CurrentUserDto,
  GuestTheme,
  KvScope,
  MemberSummary,
  PickedFile,
  ShareCardRpcInput,
  ShareCardRpcResult,
  UploadedFileDto,
} from "@daydream/contracts";
