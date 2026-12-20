import { expect, it, vi } from "vitest";
import { attachmentAccess } from "../../../platform/sdk/src/attachment-access";
import { confirmAttachment } from "./AttachmentAccess";
const member = "300c829a-df68-4f78-b736-83a89b5ba4de";
const id = "7ddca09f-ad8c-4f8f-a10d-899ec4ed2c31";
const grant = { revision: 1, linked: null, independent: [member], ceiling: [] };
const operation = attachmentAccess.replace("photos", id, grant).input.operation as Record<
  string,
  unknown
>;
const policy = async () => ({ ...grant, name: "trip.jpg" });
it("separates record inheritance from explicit authorization", () => {
  expect(attachmentAccess.policy("photos", id).name).toBe("records.request");
  expect(attachmentAccess.read("photos", id, "preview").input.operation).toMatchObject({
    id,
    variant: "preview",
  });
  expect(() => attachmentAccess.replace("photos", id, { ...grant, ceiling: [member] })).toThrow(
    "INVALID_FILE_POLICY",
  );
  expect(() =>
    attachmentAccess.replace("photos", id, { ...grant, independent: [member, member] }),
  ).toThrow("INVALID_FILE_POLICY");
});
it("requires a foreground gesture before fetching metadata or asking the owner", async () => {
  const ask = vi.fn();
  const current = vi.fn(policy);
  await expect(
    confirmAttachment(false, "photos", operation, current, ask, () => true),
  ).rejects.toThrow("FOREGROUND_REQUIRED");
  expect(current).not.toHaveBeenCalled();
  expect(ask).not.toHaveBeenCalled();
});
it("does not spend confirmation across policy or account changes", async () => {
  const ask = vi.fn(async () => "confirmed");
  const change = () =>
    confirmAttachment(true, "photos", { ...operation, revision: 0 }, policy, ask, () => true);
  await expect(change()).rejects.toThrow("FILE_POLICY_CHANGED");
  expect(ask).not.toHaveBeenCalled();
  let active = true;
  const switched = async () => {
    active = false;
    return "confirmed";
  };
  await expect(
    confirmAttachment(true, "photos", operation, policy, switched, () => active),
  ).rejects.toThrow("PRIVACY_CONTEXT_CHANGED");
  await expect(
    confirmAttachment(
      true,
      "photos",
      operation,
      policy,
      async () => null,
      () => true,
    ),
  ).rejects.toThrow("OPERATION_DENIED");
  await confirmAttachment(true, "photos", operation, policy, ask, () => true);
  expect(ask).toHaveBeenCalledWith({
    kind: "attachment",
    folder: "photos",
    id,
    name: "trip.jpg",
    grant,
  });
});
