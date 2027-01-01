import { prepareNotice } from "./LegalNotice";
import { buildVersion } from "./buildVersion";
import { native, post } from "./connection";
import statement from "./legal/notice.md?raw";
import { formatNotice, labels } from "./legal/statement";

type Product = keyof typeof labels;
const product = import.meta.env.VITE_PRODUCT as Product;
const title = labels[product];
const version = buildVersion(import.meta.env.VITE_BUILD_VERSION);
if (!title) throw Error("Unknown product");
document.title = version.endsWith("preview") ? `${title} Preview` : title;
const key = `ddh.${product}.notice`;
let preferences: Record<string, string> = {};
let saved = Promise.resolve();
const read = (name: string) => {
  if (native) return preferences[name] ?? null;
  try {
    return localStorage.getItem(name);
  } catch {
    return null;
  }
};
const save = (name: string, value: string) => {
  if (native) {
    preferences[name] = value;
    saved = saved
      .then(() => post("preferences", { name, value }))
      .catch(() => {
        window.dispatchEvent(new Event("ddh-preference-error"));
      });
    return;
  }
  try {
    localStorage.setItem(name, value);
  } catch {
    /* ephemeral profile */
  }
};
const clear = (name: string) => {
  if (native) {
    delete preferences[name];
    if (name === "ddh.tone") {
      saved = saved
        .then(() => post("preferences", { name, action: "forgetTone" }))
        .catch(() => {
          /* tolerate older native hosts without tone deletion */
        });
    }
    return;
  }
  try {
    localStorage.removeItem(name);
  } catch {
    /* ephemeral profile */
  }
};
const notice = formatNotice(statement, product, version);
type Prepared = Awaited<ReturnType<typeof prepareNotice>>;

async function start() {
  // Warm the subset brand display font asynchronously without blocking React mount.
  if (typeof document.fonts?.load === "function") {
    void document.fonts.load('600 16px "DDH Serif"', "白日梦酒店").catch(() => []);
  }
  if (native) preferences = await post("preferences").catch(() => ({}));
  return prepareNotice(product, version, notice);
}

export {
  clear,
  key,
  notice,
  preferences,
  product,
  read,
  save,
  saved,
  start,
  title,
  version,
  type Prepared,
};
