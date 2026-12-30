import { type Dict, type Profile, dict, ensure, str } from "./shared";

const disabled = "WEB_CAPABILITY_DISABLED";
const general = new Set([
  "catalog",
  "listingDetails",
  "reviews",
  "myReports",
  "deviceNotices",
  "legalRead",
  "legalRights",
  "legalWithdraw",
  "legalAccept",
  "legalChoice",
  "checkManagePrompt",
  "manageLocalPermissions",
  "cancelPrivacy",
  "endPrivacyRun",
  "close",
  "permissions",
  "revoke",
  "capabilities",
  "privacyPreferences",
  "releaseNetwork",
  "fileAbort",
]);
const groups = new Map<string, string>();
for (const [group, commands] of Object.entries({
  dreams: [
    "open",
    "review",
    "deleteReview",
    "report",
    "memberSettings",
    "sdkPolicy",
    "favorites",
    "requestAccess",
    "versionChannel",
    "studioContent",
    "local",
    "allowProgram",
    "check",
    "offlineStatus",
    "removeDownload",
    "clearCloudSnapshot",
  ],
  files: ["files", "fileRead", "fileDelete", "fileList"],
  fileUpload: ["fileBegin", "filePart", "fileCommit", "consentUpload"],
  records: [
    "read",
    "write",
    "delete",
    "records",
    "mlsPublishKeyPackages",
    "mlsClaimKeyPackage",
    "mlsCreateGroup",
    "mlsSubmitCommit",
    "mlsFetchCommits",
    "mlsFetchWelcomes",
    "mlsAckWelcome",
    "mlsGroupStatus",
    "mlsPostMessage",
    "mlsPrepareHistory",
    "mlsFetchMessages",
  ],
  functions: [
    "listConnectors",
    "connectorAccess",
    "offerConnector",
    "reviewConnector",
    "setServiceKey",
    "revokeServiceKey",
    "connectorCharges",
    "functionAccess",
    "allowFunction",
    "callFunction",
  ],
  privacy: [
    "startPrivacyRun",
    "privacyRead",
    "checkPrivacyPrompt",
    "syncPull",
    "syncCachedRead",
    "sealed",
    "openCloudManage",
    "localPrivacyPreferences",
  ],
  devices: ["devices"],
  notifications: ["notifications", "pushListen", "pushDevice", "pushInbox"],
  backgroundRun: ["backgroundRun", "backgroundSettings"],
  network: ["network", "networkSettings"],
  delegation: ["peer"],
})) {
  for (const command of commands) groups.set(command, group);
}

const probes = new Map([
  ["locationProbe", "location"],
  ["clipboardProbe", "clipboard"],
  ["delegationProbe", "delegation"],
  ["networkProbe", "network"],
  ["notificationProbe", "notifications"],
  ["backgroundProbe", "backgroundRun"],
  ["fileProbe", "files"],
  ["uploadProbe", "fileUpload"],
]);
const features = new Map([
  ["open", "dreams"],
  ["read", "records"],
  ["write", "records"],
  ["fileDelete", "files"],
  ["fileUpload", "fileUpload"],
  ["localCompute", "localCompute"],
  ["localState", "localState"],
  ["mediaPlayback", "mediaPlayback"],
]);
const trust = new Set(["beginDevice", "confirmDevice", "recoverDevice", "clearDevice"]);

// Check the intersection of operator availability and the user's confirmed
// selection before touching local data or signing a request. This is only a
// prerequisite. The operation still needs a verified issuer and its own grant.
export function requireAccess(profile: Profile, command: string, data: Dict) {
  const requireGroup = (group: string | undefined) =>
    ensure(group && profile.webCapabilities.includes(group), disabled);
  if (general.has(command) || (command === "pushDevice" && data.op === "forget")) return;
  if (
    trust.has(command) ||
    (command === "openCloudManage" &&
      ["device", "recovery", "clearDevice"].includes(String(data.kind)))
  ) {
    requireGroup("devices");
    ensure(profile.loginChoices?.retention?.retainDeviceKeys === true, "LOCAL_PERMISSION_DENIED");
    return;
  }
  if (command === "openCloudManage") {
    if (data.kind === undefined || ["login", "privacy", "all"].includes(String(data.kind))) return;
    if ((data.kind === "payment" || data.kind === "outboundSend") && profile.product === "traveler")
      return requireGroup("functions");
  }
  if (profile.product !== "traveler") return requireGroup(profile.product);
  if (command === "grant") return requireGroup(features.get(str(data.cap)));
  requireGroup(groups.get(command));
  if (command === "allowProgram") {
    ensure(Array.isArray(data.allow), "INVALID_INPUT");
    for (const key of data.allow) requireGroup(features.get(str(key)));
  }
  if (command === "check") {
    const devices = ["captureProbe", "locationProbe", "clipboardProbe"];
    ensure(
      devices.filter((key) => Object.hasOwn(data, key)).length <= 1,
      "LOCAL_PERMISSION_DENIED",
    );
    for (const [key, group] of probes) if (Object.hasOwn(data, key)) requireGroup(group);
    if (Object.hasOwn(data, "captureProbe")) {
      const device = dict(data.captureProbe).device;
      ensure(device === "screen" || device === "camera" || device === "microphone", disabled);
      requireGroup(device === "screen" ? "screenCapture" : device);
    }
  }
}
