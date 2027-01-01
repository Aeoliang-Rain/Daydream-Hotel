import release from "../../../platform/release.json";

export function buildVersion(requested?: string) {
  return requested === release.previewVersion ? release.previewVersion : release.softwareVersion;
}
