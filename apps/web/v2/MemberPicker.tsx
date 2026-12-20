import {
  Button,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  Field,
  Input,
} from "@fluentui/react-components";
import { useCallback, useRef, useState } from "react";
import type { DreamMember, MemberPage } from "../../../platform/sdk/src/members";
import type { Invocation } from "../../../platform/sdk/src/program";
import { rpc } from "./connection";

const names = { whale: "云鲸", moon: "月亮", train: "夜车", star: "星星" };
type Choice = { member: string } | { code: string } | null;
type PageRequest = (after?: string) => Promise<MemberPage>;
type Prompt = { list: PageRequest; resolve: (v: Choice) => void };
const unavailable = () => Error("MEMBER_UNAVAILABLE");

function Picker({
  title,
  prompt,
  finish,
}: { title: string; prompt: Prompt; finish: (choice: Choice) => void }) {
  const [page, set] = useState<MemberPage>();
  const [busy, wait] = useState(false);
  const [error, tell] = useState("");
  const [code, type] = useState("");
  const [selected, choose] = useState("");
  const load = async (after?: string) => {
    wait(true);
    tell("");
    choose("");
    try {
      set(await prompt.list(after));
    } catch {
      tell("暂时无法读取成员，请检查梦境权限和网络。");
    } finally {
      wait(false);
    }
  };
  return (
    <DialogBody>
      <DialogTitle>为「{title}」选择旅者</DialogTitle>
      <DialogContent>
        <div className="stack">
          <p>仅将选中的梦境内编号和本人允许的资料交给梦境。本次选择不会发送邀请或让对方加入。</p>
          {!page && (
            <Button disabled={busy} onClick={() => void load()}>
              查看已加入的旅者
            </Button>
          )}
          {page && (
            <>
              <fieldset
                aria-label="已加入的旅者"
                style={{ maxHeight: "36vh", overflow: "auto" }}
                className="stack"
              >
                {page.items.map((item) => (
                  <Button
                    key={item.member}
                    aria-pressed={selected === item.member}
                    appearance={selected === item.member ? "primary" : "secondary"}
                    disabled={busy}
                    onClick={() => {
                      type("");
                      choose(item.member);
                    }}
                  >
                    {item.avatar && names[item.avatar]} {item.nickname || "旅者"} ·{" "}
                    {item.member.slice(0, 8)}
                  </Button>
                ))}
                {!page.items.length && <small>本页暂无其他已加入的旅者。</small>}
              </fieldset>
              <div className="row">
                <Button disabled={busy} onClick={() => void load()}>
                  回到第一页
                </Button>
                {page.next && (
                  <Button disabled={busy} onClick={() => void load(page.next ?? undefined)}>
                    下一页
                  </Button>
                )}
              </div>
            </>
          )}
          <Field label="或输入对方提供的选人码" hint="限本梦境使用，未加入的旅者也可以提供选人码。">
            <Input
              autoComplete="off"
              spellCheck={false}
              maxLength={48}
              value={code}
              onChange={(_, d) => {
                type(d.value.trim());
                choose("");
              }}
            />
          </Field>
          {error && <p role="alert">{error}</p>}
        </div>
      </DialogContent>
      <DialogActions>
        <Button onClick={() => finish(null)}>取消</Button>
        <Button
          appearance="primary"
          disabled={busy || (!selected && !/^[A-Za-z0-9_-]{43}$/.test(code))}
          onClick={() => finish(selected ? { member: selected } : { code })}
        >
          确认选择
        </Button>
      </DialogActions>
    </DialogBody>
  );
}
export function useMemberPicker(title: string) {
  const active = useRef<Prompt | undefined>(undefined);
  const [prompt, set] = useState<Prompt>();
  const ask = useCallback(
    (list: PageRequest) =>
      new Promise<Choice>((resolve, reject) => {
        if (active.current) {
          reject(Error("BUSY"));
          return;
        }
        const before = document.activeElement;
        active.current = {
          list,
          resolve: (v) => {
            resolve(v);
            if (before instanceof HTMLElement)
              requestAnimationFrame(() => {
                if (before.isConnected && document.activeElement === document.body)
                  before.focus({ preventScroll: true });
              });
          },
        };
        set(active.current);
      }),
    [],
  );
  const finish = useCallback((choice: Choice = null) => {
    const value = active.current;
    active.current = undefined;
    set(undefined);
    value?.resolve(choice);
  }, []);
  return {
    ask,
    cancel: finish,
    dialog: (
      <Dialog inertTrapFocus open={!!prompt} onOpenChange={(_, d) => !d.open && finish(null)}>
        <DialogSurface>
          {prompt && <Picker title={title} prompt={prompt} finish={finish} />}
        </DialogSurface>
      </Dialog>
    ),
  };
}

export async function memberCall(
  context: object,
  source: string | undefined,
  call: Invocation,
  gesture: boolean,
  ask: (list: PageRequest) => Promise<Choice>,
  valid: () => boolean,
) {
  if (
    !source ||
    call.version !== 1 ||
    call.temporaryFile ||
    Object.keys(call.input).some((k) => call.name !== "members.list" || k !== "after")
  )
    throw Error("OPERATION_DENIED");
  const probe = async <T,>(op: string, input: object = {}) => {
    if (!valid()) throw unavailable();
    const value = await rpc<{ result?: T }>("check", {
      ...context,
      memberProbe: { source, op, ...input },
    });
    if (!valid() || !value.result) throw unavailable();
    return value.result;
  };
  if (call.name === "members.me") return probe<DreamMember>("me");
  if (call.name === "members.list") return probe<MemberPage>("list", { after: call.input.after });
  if (call.name !== "members.pick" || !gesture || !valid()) throw Error("FOREGROUND_REQUIRED");
  const picked = await ask((after) => probe<MemberPage>("picker", { after }));
  return picked ? probe<DreamMember>("choose", picked) : null;
}
