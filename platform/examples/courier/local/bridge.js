// Protocol 5 isolated local backend bridge enforcing declared dream capability boundaries.
const ALLOWED = new Set(["secure.members.self","secure.devices.requestVerification","secure.sessions.open","secure.members.invite","secure.members.remove","secure.messages.send","secure.messages.list","secure.messages.read","secure.attachments.prepare","secure.attachments.open","secure.mls.ensureKeyPackages","secure.mls.createGroup","secure.mls.syncWelcomes","secure.mls.syncCommits","secure.mls.addMember","secure.mls.removeMember","secure.mls.selfUpdate","secure.mls.encrypt","secure.mls.decrypt","secure.mls.summary","secure.mlsPublishKeyPackages","secure.mlsClaimKeyPackage","secure.mlsCreateGroup","secure.mlsSubmitCommit","secure.mlsFetchCommits","secure.mlsFetchWelcomes","secure.mlsAckWelcome"]);
export function connect() {
  return { ready: true };
}
export function invoke(call) {
  if (!call || typeof call !== "object" || typeof call.name !== "string") {
    return { allow: false, error: "OPERATION_DENIED" };
  }
  if (!ALLOWED.has(call.name) || call.version !== 1 || !call.input || typeof call.input !== "object" || Array.isArray(call.input)) {
    return { allow: false, error: "OPERATION_DENIED" };
  }
  return {
    allow: true,
    call: {
      name: call.name,
      version: call.version,
      input: call.input,
      ...(call.temporaryFile === true ? { temporaryFile: true } : {}),
    },
  };
}
