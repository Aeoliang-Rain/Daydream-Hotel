import { describe, expect, it } from "vitest";
import { createMlsClient } from "../../../platform/sdk/src/e2ee";
import { coordinates, createMailbox } from "./mls-mailbox";

const id = (n: number) => `12345678-1234-4123-8123-${String(n).padStart(12, "0")}`;
const group = id(1);
const pair = id(2);
const device = { instanceId: id(3), userId: id(4), deviceId: id(5) };
const unused = async (): Promise<never> => {
  throw Error("unexpected operation");
};

function inbox(texts: (string | null)[], history = -1) {
  const opened: number[] = [];
  const synced: string[] = [];
  const joined: string[][] = [];
  const packets = texts.map((_, i) => ({
    groupId: group,
    id: id(i + 10),
    seq: 10 + 3 * i,
    route: "mail",
    senderId: device.userId,
    senderDevice: device.deviceId,
    transportGroup: i === history ? pair : group,
    sourceId: i === history ? id(6) : null,
    targetDeviceId: i === history ? device.deviceId : null,
    epoch: 1,
    ciphertextB64: btoa(String(i)),
  }));
  const control = createMlsClient(async <T>(command: string, data: unknown) => {
    expect(command).toBe("mlsFetchMessages");
    const { after } = data as { after: number };
    const remaining = packets.filter((packet) => packet.seq > after);
    return { messages: remaining.slice(0, 16), hasMore: remaining.length > 16 } as T;
  });
  const mailbox = createMailbox({
    control,
    device: async () => device,
    encodeGroup: (g) => g,
    join: async (groups) => joined.push([...groups]),
    sync: async (g) => synced.push(g),
    local: async <T>(op: string, args: unknown) => {
      expect(op).toBe("mlsOpenDelivery");
      const index = Number(atob((args as { ciphertextB64: string }).ciphertextB64));
      const packet = packets[index]!;
      expect(opened).not.toContain(packet.seq);
      opened.push(packet.seq);
      const text = texts[index];
      if (text === null) throw Error("MISSING_KEY");
      return {
        groupIdB64: packet.transportGroup,
        sender: device,
        epoch: packet.epoch,
        aadB64: btoa(coordinates(packet)),
        plaintextB64: btoa(String.fromCharCode(...new TextEncoder().encode(text))),
      } as T;
    },
    beforeSend: unused,
    create: unused,
    add: unused,
    summary: unused,
  });
  return { fetch: (after = 0) => mailbox.fetch(group, "mail", after), opened, synced, joined };
}

describe("MLS mailbox presentation pages", () => {
  it("only processes invitations needed by this page, including the historical transport", async () => {
    const box = inbox(Array(17).fill("short"), 16);
    const first = await box.fetch();
    expect(box.joined).toEqual([[group]]);
    await box.fetch(first.cursor);
    expect(box.joined).toEqual([[group], [group, pair]]);
  });
  it("keeps server pagination, sparse sequences and an empty tail cursor", async () => {
    const box = inbox(Array(17).fill("short"));
    const first = await box.fetch();
    expect(first.items).toHaveLength(16);
    expect(first).toMatchObject({ cursor: 55, hasMore: true });
    const last = await box.fetch(first.cursor);
    expect(last.items).toHaveLength(1);
    expect(last).toMatchObject({ cursor: 58, hasMore: false });
    expect(await box.fetch(last.cursor)).toEqual({
      groupId: group,
      items: [],
      cursor: 58,
      hasMore: false,
    });
  });

  it("delivers long Chinese text once, without opening a later page or losing its cursor", async () => {
    const texts = Array.from({ length: 16 }, (_, i) =>
      String.fromCharCode(0x4e00 + i).repeat(2048),
    );
    const box = inbox(texts);
    const seen: string[] = [];
    let cursor = 0;
    do {
      const page = await box.fetch(cursor);
      expect(page.items.length).toBeGreaterThan(0);
      expect(page.cursor).toBe(page.items.at(-1)?.seq);
      expect(page.cursor).toBeGreaterThan(cursor);
      expect(box.opened.slice(seen.length)).toEqual(page.items.map((item) => item.seq));
      expect(new TextEncoder().encode(JSON.stringify(page)).length).toBeLessThanOrEqual(56 * 1024);
      for (const item of page.items) {
        if (!("text" in item)) throw Error("missing text");
        seen.push(item.text);
      }
      expect(page.hasMore).toBe(seen.length < texts.length);
      if (!page.hasMore) break;
      cursor = page.cursor;
    } while (seen.length < texts.length);
    expect(seen).toEqual(texts);
  });

  it("accounts for JSON escaping before opening a history transport", async () => {
    const text = `x${"\u0001".repeat(7999)}`;
    const box = inbox([text, text, null], 1);
    const first = await box.fetch();
    expect(first).toMatchObject({ cursor: 10, hasMore: true, items: [{ text }] });
    expect(box.opened).toEqual([10]);
    expect(box.synced).toEqual([group]);
    const history = await box.fetch(first.cursor);
    expect(history).toMatchObject({
      cursor: 13,
      hasMore: true,
      items: [{ sourceId: id(6), text }],
    });
    expect(box.synced).toEqual([group, pair]);
    expect(await box.fetch(history.cursor)).toMatchObject({
      cursor: 16,
      hasMore: false,
      items: [{ error: "MISSING_KEY" }],
    });
    expect(box.opened).toEqual([10, 13, 16]);
  });

  it("reports an out-of-contract text item without blocking the next delivery", async () => {
    const box = inbox(["x".repeat(8001), "next"]);
    expect(await box.fetch()).toMatchObject({
      cursor: 13,
      hasMore: false,
      items: [{ error: "RESULT_LIMIT" }, { text: "next" }],
    });
  });
});
