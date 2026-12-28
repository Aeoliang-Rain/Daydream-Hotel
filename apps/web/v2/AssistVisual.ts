import {
  type ButtonBox,
  type SurfaceOwner,
  type Task,
  ensure,
  hit,
  namedPage,
  ownerMatches,
  sameGrant,
  validate,
} from "./AssistProtocol";

const owners = new Set<SurfaceOwner>();
const canvases = new WeakMap<SurfaceOwner, HTMLCanvasElement>();
export function registerSurface(owner: SurfaceOwner) {
  owners.add(owner);
  return () => {
    owners.delete(owner);
    canvases.get(owner)?.remove();
    canvases.delete(owner);
  };
}
const obstruction =
  '[role="dialog"],[role="alertdialog"],[role="menu"],[aria-modal="true"],dialog[open],.fui-PopoverSurface,[data-trusted-overlay]';
export function foreground() {
  return (
    window.top === window &&
    !document.hidden &&
    document.hasFocus() &&
    !Array.from(document.querySelectorAll<HTMLElement>(obstruction)).some(
      (el) => el.getClientRects().length,
    )
  );
}
function exposed(el: HTMLElement) {
  const r = el.getBoundingClientRect();
  ensure(
    el.isConnected &&
      el.ownerDocument === document &&
      r.width > 1 &&
      r.height > 1 &&
      r.left >= 0 &&
      r.top >= 0 &&
      r.right <= innerWidth &&
      r.bottom <= innerHeight &&
      !el.closest("[hidden],[inert],[aria-hidden=true]"),
  );
  // Sample inside the curved edge. A point in the cut-out of a Fluent
  // button belongs to its parent row, even on an unobstructed surface.
  const edge = Math.min(
    r.width / 4,
    r.height / 4,
    1 + (Number.parseFloat(getComputedStyle(el).borderTopRightRadius) || 0),
  );
  for (const x of [r.left + edge, r.left + r.width / 2, r.right - edge])
    for (const y of [r.top + edge, r.top + r.height / 2, r.bottom - edge]) {
      const at = document.elementFromPoint(x, y);
      ensure(at && el.contains(at));
    }
  return [r.x, r.y, r.width, r.height];
}
/** Only inspect the host's trusted, declarative section. The screenshot is a
 * new rendering of public strings. No window/desktop pixels are read. */
function layout(owner: SurfaceOwner) {
  const { host, model, draft } = owner;
  ensure(
    !owner.locked() &&
      host.isConnected &&
      host.ownerDocument === document &&
      host.closest(".dreamSlot:not([hidden])"),
  );
  const section = host.querySelector<HTMLElement>(":scope > section[data-public-display]");
  ensure(
    section &&
      model.text.length <= 2048 &&
      model.actions.length <= 12 &&
      (!draft || (!draft.value && draft.type === "text" && !draft.disabled)),
  );
  const heading = section.querySelector<HTMLElement>(":scope > h2");
  const text = section.querySelector<HTMLElement>(":scope > p");
  const buttons = section.querySelectorAll<HTMLButtonElement>(":scope > .row > button");
  ensure(heading && text && buttons.length === model.actions.length && !!model.input === !!draft);
  const geometry = [
    exposed(heading),
    ...(model.text ? [exposed(text)] : []),
    ...(draft ? [exposed(draft)] : []),
  ];
  const controls = model.actions.map(({ id, label }, index) => {
    const button = buttons[index];
    ensure(button && !button.disabled && button.getAttribute("aria-disabled") !== "true");
    geometry.push(exposed(button));
    return { id, label, role: "button" };
  });
  if (model.input) controls.push({ id: "_draft", role: "input", label: model.input.label });
  return { controls, stamp: JSON.stringify(geometry) };
}
function visual(owner: SurfaceOwner) {
  // Inherit the actual Fluent theme. Reuse one hidden canvas for this owner
  // instead of appending and removing it for each title, paragraph and action.
  let canvas = canvases.get(owner);
  if (!canvas || canvas.parentNode !== owner.host) {
    canvas?.remove();
    canvas = document.createElement("canvas");
    canvas.hidden = true;
    owner.host.append(canvas);
    canvases.set(owner, canvas);
  }
  try {
    return drawPublicView(owner, canvas);
  } finally {
    // No bitmap survives a completed or failed request.
    canvas.width = 0;
    canvas.height = 0;
  }
}
function drawPublicView(owner: SurfaceOwner, canvas: HTMLCanvasElement) {
  canvas.width = 720;
  canvas.height = 1080;
  const graphics = canvas.getContext("2d", { alpha: false });
  ensure(graphics);
  const ctx = graphics;
  const palette = getComputedStyle(owner.host);
  const token = (name: string) => {
    const value = palette.getPropertyValue(name).trim();
    ensure(value);
    return value;
  };
  ctx.fillStyle = token("--colorNeutralBackground1");
  ctx.fillRect(0, 0, 720, 1080);
  let y = 26;
  const boxes: ButtonBox[] = [];
  type Face = "assistTitle" | "assistBody" | "assistCaption";
  function font(face: Face) {
    if (canvas.className !== face) canvas.className = face;
    ctx.font = "inherit";
  }
  function write(text: string, face: Face, height: number, color: string) {
    font(face);
    ctx.fillStyle = color;
    ctx.textBaseline = "top";
    const line = (s: string) => {
      ensure(y + height < 1070);
      ctx.fillText(s, 26, y, 668);
      y += height;
    };
    for (const para of text.split("\n")) {
      let row = "";
      for (const c of para) {
        if (ctx.measureText(row + c).width > 664) {
          line(row);
          row = "";
        }
        row += c;
      }
      line(row);
    }
    y += 14;
  }
  const { model } = owner;
  write(model.title, "assistTitle", 32, token("--colorNeutralForeground1"));
  write(model.text, "assistBody", 27, token("--colorNeutralForeground1"));
  if (model.input) write(model.input.label, "assistBody", 25, token("--colorNeutralForeground2"));
  if (model.actions.length) font("assistCaption");
  for (const a of model.actions) {
    ensure(y + 52 < 1070);
    ctx.fillStyle = token("--colorBrandBackground");
    ctx.fillRect(26, y, 668, 50);
    ctx.fillStyle = token("--colorNeutralForegroundOnBrand");
    ctx.textBaseline = "middle";
    ctx.fillText(a.label, 46, y + 25, 628);
    boxes.push({ id: a.id, x: 26, y, w: 668, h: 50 });
    y += 62;
  }
  const data = ctx.getImageData(0, 0, 720, y + 10);
  canvas.height = y + 10;
  ctx.putImageData(data, 0, 0);
  const png = canvas.toDataURL("image/png").slice("data:image/png;base64,".length);
  ensure(png.startsWith("iVBOR") && png.length <= 496 * 1024);
  return { boxes, result: { png, width: canvas.width, height: canvas.height } };
}
type Ticket = {
  view: string;
  task: Task;
  owner: SurfaceOwner;
  stamp: string;
  boxes: ButtonBox[];
  expires: number;
};
export function viewSession() {
  let ticket: Ticket | undefined;
  let generation = 0;
  function invalidate() {
    ticket = undefined;
    generation++;
  }
  type Check = () => Promise<void>;
  async function run(
    task: Task,
    account: string,
    authorize: Check,
    open: (task: Task, check: Check) => Promise<void>,
    ask: (text: string) => Promise<boolean>,
  ) {
    validate(task, account);
    const serial = generation;
    function unchanged() {
      ensure(serial === generation && foreground());
      validate(task, account);
    }
    async function check() {
      unchanged();
      await authorize();
      unchanged();
    }
    await check();
    const prev = ticket;
    ticket = undefined;
    if (task.kind === "open") {
      await open(task, check);
      if (namedPage(task)) {
        // A fresh tab will register after the first render. Never replay the open.
        const until = performance.now() + 3000;
        const targets = () => Array.from(owners).filter((o) => ownerMatches(o, task));
        while (!targets().length && performance.now() < until) {
          unchanged();
          await new Promise((resolve) => window.setTimeout(resolve, 25));
        }
        const matching = targets();
        const owner = matching[0];
        ensure(matching.length === 1 && owner);
        const current = async () => {
          await check();
          ensure(
            owners.has(owner) &&
              !owner.locked() &&
              owner.host.ownerDocument === document &&
              owner.host.isConnected &&
              owner.host.closest(".dreamSlot:not([hidden])"),
          );
        };
        await current();
        ensure(await ask(JSON.stringify(task.input, null, 2)));
        await current();
        await owner.act(task, current);
      }
      return { opened: true };
    }
    const matching = Array.from(owners).filter((o) => ownerMatches(o, task));
    ensure(matching.length === 1 && matching[0]);
    const owner = matching[0];
    const { controls, stamp } = layout(owner);
    const model = owner.model;
    const verify = () => {
      unchanged();
      ensure(owners.has(owner) && layout(owner).stamp === stamp);
    };
    if (task.kind === "read" || task.kind === "visual") {
      const view = crypto.randomUUID();
      const image = task.kind === "visual" ? visual(owner) : undefined;
      await check();
      verify();
      ticket = { task, view, owner, stamp, boxes: image?.boxes ?? [], expires: Date.now() + 30000 };
      return image
        ? { view, ...image.result }
        : { view, title: model.title, text: model.text, controls };
    }
    const i = task.input;
    ensure(
      prev &&
        sameGrant(prev.task, task) &&
        prev.expires > Date.now() &&
        prev.owner === owner &&
        prev.stamp === stamp &&
        prev.view === i.view,
    );
    const point = task.kind === "point";
    ensure(prev.task.kind === (point ? "visual" : "read"));
    if (!point && i.action === "fill") {
      const value = i.text;
      const draft = owner.draft;
      ensure(
        draft &&
          model.input &&
          typeof value === "string" &&
          value.length <= model.input.limit &&
          model.input.limit <= 4096,
      );
      ensure(await ask(value));
      await check();
      verify();
      ensure(!draft.readOnly && !draft.value && prev.expires > Date.now());
      owner.taint();
      draft.value = value;
    } else {
      const id = point ? hit(prev.boxes, i.x as number, i.y as number) : i.id;
      ensure(typeof id === "string" && model.actions.some((a) => a.id === id));
      await check();
      verify();
      ensure(prev.expires > Date.now());
      await owner.act(id, async () => {
        await check();
        verify();
        ensure(prev.expires > Date.now());
      });
    }
    return { applied: true };
  }
  return { run, invalidate };
}
