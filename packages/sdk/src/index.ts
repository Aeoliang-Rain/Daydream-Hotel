export { PROTOCOL_VERSION, SDK_VERSION } from "@daydream/contracts";

export {
  DaydreamError,
  isDaydreamError,
  type DaydreamErrorOptions,
  type GuestErrorCode,
  type GuestErrorDetails,
  type GuestErrorIssue,
} from "./errors.js";

export type {
  AudioControlEvent,
  BackgroundAudioStateEvent,
  ComputeProgressEvent,
  DeclaredEndpoint,
  FormFactor,
  GuestAppInfo,
  GuestEnvSnapshot,
  GuestLaunchContext,
  GuestSafeArea,
  MediaAudioFrameEvent,
  MediaStreamKind,
  MediaStreamLifecycleState,
  MediaStreamStateEvent,
  MediaVideoFrameEvent,
  PermissionChangedEvent,
} from "./runtime.js";

export { env } from "./env.js";
export { user } from "./user.js";
export { members } from "./members.js";
export {
  kv,
  managedData,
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
export {
  permissions,
  type LocationPermissionLevel,
  type PermissionChangeHandler,
  type PermissionGrantState,
  type PermissionId,
  type PermissionRequestOptions,
  type PermissionState,
  type PermissionStatusDto,
  type PermissionsApi,
} from "./permissions.js";
export {
  vault,
  type VaultApi,
  type VaultClearResult,
  type VaultDeleteOptions,
  type VaultEntryMeta,
  type VaultGetOptions,
  type VaultListOptions,
  type VaultListResult,
  type VaultSetOptions,
  type VaultStats,
  type VaultTier,
  type VaultValue,
} from "./vault.js";
export {
  media,
  type CameraStreamHandle,
  type CameraStreamOptions,
  type CapturePhotoOptions,
  type CaptureScreenOptions,
  type CapturedPhoto,
  type MediaApi,
  type MediaStreamState,
  type MicrophoneStreamHandle,
  type MicrophoneStreamOptions,
  type RecordAudioClipOptions,
  type RecordedAudioClip,
  type ScreenStreamHandle,
} from "./media.js";
export {
  audio,
  type AudioApi,
  type AudioMimeType,
  type BackgroundAudioApi,
  type BackgroundAudioControlResult,
  type BackgroundAudioSetSourceResult,
  type BackgroundAudioSource,
  type BackgroundAudioStatus,
  type ForegroundAudioState,
} from "./audio.js";
export {
  notifications,
  type NotificationCancelResult,
  type NotificationScheduleInput,
  type NotificationScheduleResult,
  type NotificationSendInput,
  type NotificationSendResult,
  type NotificationsApi,
  type ScheduledNotificationItem,
} from "./app-notifications.js";
export {
  clipboard,
  display,
  haptics,
  location,
  type ClipboardApi,
  type DisplayApi,
  type HapticKind,
  type HapticsApi,
  type LocationApi,
  type LocationOptions,
  type LocationPosition,
} from "./extensions.js";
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
