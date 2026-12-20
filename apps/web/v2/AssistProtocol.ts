import { publicPages } from "../../../platform/sdk/src/peer";
import { type Program, type ViewModel, checkFields } from "../../../platform/sdk/src/program";
export const tasks = {
  requestMicrophone: "申请前台录音",
  open: "打开",
  read: "读取公开控件",
  control: "操作公开控件",
  visual: "获取公开画面",
  point: "按画面定位",
};
export type Task = {
  id: string;
  account: string;
  dream: string;
  digest: string;
  epoch: number;
  expires: number;
  caller: string;
  grant: string;
  kind: keyof typeof tasks;
  input: Record<string, unknown>;
};
const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;
export function ensure(ok: unknown): asserts ok {
  if (!ok) throw Error("VIEW_DENIED");
}
const plain = (value: unknown): value is Record<string, unknown> =>
  !!value && typeof value === "object" && !Array.isArray(value);
export function validate(task: Task, account: string) {
  ensure(
    task.account === account &&
      uuid.test(account) &&
      uuid.test(task.id) &&
      uuid.test(task.grant) &&
      uuid.test(task.dream) &&
      /^[0-9a-f]{64}$/.test(task.digest) &&
      Number.isSafeInteger(task.epoch) &&
      task.epoch >= 0 &&
      Number.isSafeInteger(task.expires) &&
      task.expires * 1000 > Date.now(),
  );
  ensure(
    typeof task.caller === "string" &&
      task.caller.trim() &&
      task.caller.length <= 128 &&
      !/[\p{Cc}\p{Cf}]/u.test(task.caller),
  );
  const i = task.input;
  ensure(plain(i) && Object.hasOwn(tasks, task.kind));
  const keys = (...names: string[]) => Object.keys(i).every((k) => names.includes(k));
  if (task.kind === "requestMicrophone") {
    ensure(
      keys("purpose", "automatic") &&
        typeof i.purpose === "string" &&
        i.purpose.trim().length > 0 &&
        i.purpose.length <= 320 &&
        typeof i.automatic === "boolean",
    );
  } else if (task.kind === "open") {
    if (!Object.hasOwn(i, "path") || i.path === "/") {
      ensure(
        keys("path", "params") &&
          (!Object.hasOwn(i, "params") || (plain(i.params) && Object.keys(i.params).length === 0)),
      );
    } else {
      // A page key, never a URL. Independently check its signed declaration before focus.
      ensure(
        keys("path", "params", "version") &&
          typeof i.path === "string" &&
          i.path.length <= 65 &&
          /^\/[a-zA-Z][a-zA-Z0-9_-]*(?:\.[a-zA-Z][a-zA-Z0-9_-]*)*$/u.test(i.path) &&
          Number.isSafeInteger(i.version) &&
          (i.version as number) > 0 &&
          plain(i.params) &&
          JSON.stringify(i.params).length <= 1024 &&
          !/dhr1_|bearer\s|[A-Za-z0-9_-]{40,}/i.test(JSON.stringify(i.params)) &&
          !Object.keys(i.params).some((k) => sensitiveField.test(k)) &&
          !/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(i.path) &&
          Object.values(i.params)
            .flat()
            .every((v) => typeof v !== "string" || !/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(v)),
      );
    }
  } else if (task.kind === "control") {
    ensure(typeof i.view === "string" && uuid.test(i.view));
    if (i.action === "click")
      ensure(
        keys("view", "id", "action") &&
          typeof i.id === "string" &&
          /^[a-zA-Z0-9.-]{1,64}$/.test(i.id),
      );
    else
      ensure(
        i.action === "fill" &&
          keys("view", "id", "action", "text") &&
          i.id === "_draft" &&
          typeof i.text === "string" &&
          i.text.length <= 4096 &&
          i.text.length > 0 &&
          !/[\p{Cc}\p{Cf}]/u.test(i.text),
      );
  } else if (task.kind === "point") {
    ensure(
      keys("view", "x", "y") &&
        typeof i.view === "string" &&
        uuid.test(i.view) &&
        Number.isSafeInteger(i.x) &&
        Number.isSafeInteger(i.y),
    );
  } else ensure(keys());
}
export const sensitiveField =
  /token|password|credential|secret|authorization|passphrase|private[_-]?key|session|cookie|api[_-]?key/i;
export const namedPage = (task: Task) =>
  task.kind === "open" && typeof task.input.path === "string" && task.input.path !== "/";

export function pageSpec(p: Program | { format: "daydream.library/1" }, task: Task) {
  validate(task, task.account);
  ensure(namedPage(task) && p.format === "daydream.dream/1" && publicPages(p) && localDisplay(p));
  const spec = p.actions.find(
    (a) =>
      a.permission === "navigate" &&
      `/${a.name}` === task.input.path &&
      a.version === task.input.version,
  );
  ensure(spec && checkFields(spec.input, task.input.params));
  return spec;
}
export function pageState(reply: unknown) {
  const next = viewState(reply);
  ensure(next !== undefined);
  return next;
}
export function localDisplay(p: Program) {
  const main = p.defaultFrontend && p.layers[p.defaultFrontend];
  return (
    !!main &&
    main.kind === "js" &&
    main.role === "frontend" &&
    ((Object.keys(p.layers).length === 1 && !p.actions.length) ||
      (publicPages(p) && Object.values(p.layers).every((l) => l === main || l.kind === "wasm"))) &&
    !main.services?.length &&
    !main.allow?.length &&
    !main.imports?.length &&
    !main.secure?.length &&
    !Object.keys(main.requires).length &&
    !p.resources.length &&
    !p.connections?.length &&
    !p.capture?.length &&
    !p.location?.length &&
    !p.members?.length &&
    !p.clipboard?.length &&
    !(
      "notifications" in p &&
      p.notifications &&
      (!Array.isArray(p.notifications) || p.notifications.length)
    ) &&
    !p.dataMigrations?.length &&
    !p.requirements.required.length &&
    !p.requirements.optional.length &&
    !p.requirements.localState
  );
}
export function viewState(response: unknown) {
  ensure(plain(response) && Object.keys(response).every((k) => k === "state"));
  return response.state;
}
export type ButtonBox = { id: string; x: number; y: number; w: number; h: number };
export function hit(boxes: ButtonBox[], x: number, y: number) {
  const hits = boxes.filter((b) => x >= b.x && x < b.x + b.w && y >= b.y && y < b.y + b.h);
  ensure(hits.length === 1 && hits[0]);
  return hits[0].id;
}
export interface SurfaceOwner {
  account: string;
  dream: string;
  digest: string;
  epoch: number;
  model: ViewModel;
  host: HTMLElement;
  draft: HTMLInputElement | null;
  locked: () => boolean;
  taint: () => void;
  act: (id: string | Task, confirm: () => Promise<void>) => Promise<void>;
}
export function ownerMatches(owner: SurfaceOwner, t: Task) {
  return (
    owner.account === t.account &&
    owner.dream === t.dream &&
    owner.digest === t.digest &&
    owner.epoch === t.epoch
  );
}
export function sameGrant(first: Task, other: Task) {
  return (
    first.grant === other.grant &&
    first.caller === other.caller &&
    first.account === other.account &&
    first.dream === other.dream &&
    first.digest === other.digest &&
    first.epoch === other.epoch
  );
}
