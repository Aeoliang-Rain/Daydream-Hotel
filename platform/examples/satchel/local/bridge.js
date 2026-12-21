// Protocol 5 isolated local backend bridge enforcing declared dream capability boundaries.
const ALLOWED = new Set(["records.request"]);
const ALLOWED_RESOURCES = new Set([
  "draft",
  "notes",
  "privateNotes",
  "localDraw",
  "media",
  "privatePhotos",
  "privatePlain",
  "privatePlainFolder",
]);
export function connect() {
  return { ready: true };
}
export function invoke(call) {
  if (!call || typeof call !== "object" || typeof call.name !== "string") {
    return { allow: false, error: "OPERATION_DENIED" };
  }
  if (
    !ALLOWED.has(call.name) ||
    call.version !== 1 ||
    !call.input ||
    typeof call.input !== "object" ||
    Array.isArray(call.input)
  ) {
    return { allow: false, error: "OPERATION_DENIED" };
  }
  if (call.name === "records.request") {
    const res = call.input?.resource;
    if (typeof res !== "string" || !ALLOWED_RESOURCES.has(res)) {
      return { allow: false, error: "OPERATION_DENIED" };
    }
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
