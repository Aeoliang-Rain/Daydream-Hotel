import assert from "node:assert/strict";
import { verifyCatalog } from "./verify-catalog.mjs";

export async function verifyListing({ rpc, db, dream }) {
  await db.query(
    "INSERT INTO traveler(subject,name,operator,creator) VALUES('moderation-qa','审核',true,true)",
  );
  const page = await rpc("editListing", { dream }, "studio");
  assert.equal(page.revision, 0);
  await rpc("editListing", { dream }, "studio", 404, "moderation-qa");
  const photo =
    "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
  const updated = {
    ...page,
    dream,
    creator: "晨曦",
    description: "这是一个示例项目。",
    privacy: "只处理本地记录。",
    agreement: "测试协议",
    group: "阅读与创作",
    icon: photo,
    images: [{ src: photo, alt: "测试截图" }],
  };
  await rpc(
    "saveListing",
    { ...updated, icon: "data:image/svg+xml;base64,PHN2Zy8+" },
    "studio",
    400,
  );
  await rpc(
    "saveListing",
    { ...updated, images: [{ src: "https://example.invalid/tracking", alt: "拒绝" }] },
    "studio",
    400,
  );
  await rpc("saveListing", updated, "traveler", 403);
  await rpc("saveListing", updated, "studio", 404, "moderation-qa");
  assert.equal((await rpc("saveListing", updated, "studio")).revision, 1);
  await rpc("saveListing", updated, "studio", 409);
  const stored = await rpc("listingDetails", { dream });
  assert.equal(stored.creator, updated.creator);
  assert.equal(stored.images[0].alt, "测试截图");
  assert.match(stored.images[0].src, /^data:image\/jpeg;base64,/);
  const [listing] = await rpc("catalog", { ids: [dream], limit: 1 });
  assert.equal(listing.group, updated.group);
  assert.equal(listing.detailsAvailable, true);
  assert.match(listing.icon, /^data:image\/png;base64,/);
  const reviewer = await rpc("reviews", { dream });
  assert.equal(reviewer[0].mine, true);
  const review = reviewer[0].id;
  assert.equal((await rpc("reviews", { dream }, "traveler", 200, "bob"))[0].mine, false);
  const abuse = { dream, kind: "review", review, reason: "核验这条评价" };
  await rpc("report", abuse, "traveler", 404);
  await rpc("report", { ...abuse, kind: "appeal" }, "traveler", 404, "bob");
  const complaint = await rpc("report", abuse, "traveler", 200, "bob");
  await rpc("report", abuse, "traveler", 409, "bob");
  const approve = { id: complaint.id, decision: "hide", resolution: "审核后隐藏" };
  await rpc("moderateListing", approve, "traveler", 403);
  await rpc("moderateListing", approve, "admin", 409);
  await rpc("review", { dream, score: 3, text: "后来我再读一遍。", revision: 1 });
  await rpc("review", { dream, score: 1, text: "旧修改", revision: 1 }, "traveler", 409);
  const queue = await rpc("listingReports", {}, "admin", 200, "moderation-qa");
  assert.equal(queue.find((c) => c.id === complaint.id).canAct, false);
  await rpc("moderateListing", approve, "admin", 409, "moderation-qa");
  await rpc("moderateListing", { ...approve, decision: "dismiss" }, "admin", 200, "moderation-qa");
  const repeat = await rpc("report", abuse, "traveler", 200, "bob");
  await rpc("moderateListing", { ...approve, id: repeat.id }, "admin", 200, "moderation-qa");
  assert.equal((await rpc("reviews", { dream }, "traveler", 200, "bob")).length, 0);
  assert.equal((await rpc("reviews", { dream }))[0].hidden, true);
  const appeal = await rpc("report", { ...abuse, kind: "appeal" });
  await rpc(
    "moderateListing",
    { id: appeal.id, decision: "restore", resolution: "接受说明" },
    "admin",
    200,
    "moderation-qa",
  );
  assert.equal((await rpc("myReports"))[0].decision, "restore");
  const after = (await rpc("reviews", { dream }, "traveler", 200, "bob"))[0];
  await rpc("deleteReview", { dream, revision: after.revision }, "traveler", 409, "bob");
  await rpc("deleteReview", { dream, revision: after.revision });
  assert.equal((await rpc("reviews", { dream })).length, 0);
  await rpc("review", { dream, score: 4, text: "好" });
  await verifyCatalog({ rpc, db, dream });
  await db.query("UPDATE traveler SET enabled=false WHERE subject='moderation-qa'");
  console.log(
    "Store media, public profile, revision-bound moderation, private appeal and removal OK",
  );
}
