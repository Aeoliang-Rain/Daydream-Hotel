import type { Account } from "../../../platform/sdk/src/client";
import type { Resource } from "../../../platform/sdk/src/program";
import type { RecordContext } from "../../../platform/sdk/src/records";
import { storageHost } from "../../../platform/sdk/src/storage-host";
import { native, rpc } from "./connection";
import { type Current, assertAccount, operation, status } from "./device-host";
import type { Dialogs } from "./secure-host";
import { resized } from "./secure-media";

const LOSS_WARNING =
  "密码仅用于本机派生密钥，平台无法找回；丢失密码将导致此存储对象数据永久丢失，且备份无法恢复。";

function webPasswordModal(
  mode: "create" | "unlock",
  resource: Resource,
): Promise<Uint8Array | null> {
  if (typeof document === "undefined") return Promise.resolve(null);
  return new Promise((resolve) => {
    const dialog = document.createElement("dialog");
    dialog.className = "confirmDialog";
    const heading = document.createElement("h3");
    heading.textContent =
      mode === "create" ? `设置加密密码 · ${resource.label}` : `输入密码解锁 · ${resource.label}`;
    dialog.appendChild(heading);

    const form = document.createElement("form");
    form.className = "stack";
    if (mode === "create") {
      const warn = document.createElement("p");
      warn.textContent = LOSS_WARNING;
      form.appendChild(warn);
    }

    const input1 = document.createElement("input");
    input1.type = "password";
    input1.autocomplete = "off";
    input1.placeholder = mode === "create" ? "输入新加密密码" : "输入解锁密码";
    input1.setAttribute("aria-label", input1.placeholder);
    form.appendChild(input1);

    let input2: HTMLInputElement | undefined;
    let ack: HTMLInputElement | undefined;
    if (mode === "create") {
      input2 = document.createElement("input");
      input2.type = "password";
      input2.autocomplete = "off";
      input2.placeholder = "再次输入密码确认";
      input2.setAttribute("aria-label", input2.placeholder);
      form.appendChild(input2);

      const label = document.createElement("label");
      ack = document.createElement("input");
      ack.type = "checkbox";
      label.appendChild(ack);
      label.appendChild(document.createTextNode(" 我已确认：密码丢失后数据永久丢失且备份不可恢复"));
      form.appendChild(label);
    }

    const err = document.createElement("p");
    err.setAttribute("role", "alert");
    form.appendChild(err);

    const row = document.createElement("div");
    row.className = "row";
    const cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.textContent = "取消";
    const okBtn = document.createElement("button");
    okBtn.type = "submit";
    okBtn.textContent = mode === "create" ? "确认设置密码" : "解锁";
    row.appendChild(cancelBtn);
    row.appendChild(okBtn);
    form.appendChild(row);
    dialog.appendChild(form);

    let done = false;
    const finish = (value: Uint8Array | null) => {
      if (done) return;
      done = true;
      input1.value = "";
      if (input2) input2.value = "";
      dialog.close();
      dialog.remove();
      resolve(value);
    };
    cancelBtn.addEventListener("click", () => finish(null));
    dialog.addEventListener("cancel", (e) => {
      e.preventDefault();
      finish(null);
    });
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      if (mode === "create" && !ack?.checked) {
        err.textContent = "请先勾选不可恢复风险确认";
        return;
      }
      const first = new TextEncoder().encode(input1.value);
      if (first.length === 0 || first.length > 1024) {
        first.fill(0);
        err.textContent = "密码长度需为 1–1024 字节";
        return;
      }
      if (mode === "create" && input2) {
        const second = new TextEncoder().encode(input2.value);
        const same = first.length === second.length && first.every((b, idx) => b === second[idx]);
        second.fill(0);
        if (!same) {
          first.fill(0);
          err.textContent = "两次输入的密码不一致";
          return;
        }
      }
      finish(first);
    });
    document.body.appendChild(dialog);
    dialog.showModal();
    input1.focus();
  });
}

// Envelopes and device directory remain in the trusted client. ProgramView
// obtains the resource from the signed program, and handles privacy before
// releasing decrypted values. A key operation never creates a new identity.
export function storageBridge(
  account: Account,
  identity: RecordContext,
  source: string,
  ui: Dialogs,
) {
  if (!source) throw Error("UNDECLARED_OPERATION");
  const store = storageHost(account, identity, {
    check: () => assertAccount(account),
    current: (local) =>
      local
        ? operation<Current | null>(account, "status", undefined, { location: "local" })
        : status(account),
    operation: <T>(op: string, generation: string, args: unknown) =>
      operation<T>(account, op, generation, args),
    resized,
    authorizeUpload: async (descriptor, resource, file) => {
      assertAccount(account);
      const dream = identity.dream;
      const allowed = await rpc<string[]>("permissions", { dream });
      assertAccount(account);
      if (allowed.includes("fileUpload")) return;
      const choice = await ui.prompt({
        kind: "storage",
        action: "upload",
        resource,
        object: descriptor.vault.item,
        name: file.name,
        bytes: file.size,
      });
      assertAccount(account);
      if (choice === "once") await rpc("consentUpload", descriptor);
      else if (choice === "always") await rpc("grant", { dream, cap: "fileUpload" });
      else throw Error("CANCELLED");
      assertAccount(account);
    },
    nativePasswordPrompt: native,
    passwordPrompt: native ? undefined : webPasswordModal,
  });
  return { ...store, prompt: ui.prompt };
}
