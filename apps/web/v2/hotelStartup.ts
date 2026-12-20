import { prepareNotice } from "./LegalNotice";
import { native, post } from "./connection";
import statement from "./legal/notice.md?raw";
import { formatNotice, labels } from "./legal/statement";

type Product = keyof typeof labels;
const product = import.meta.env.VITE_PRODUCT as Product;
const title = labels[product];
const version = import.meta.env.VITE_BUILD_VERSION === "0.2.1-preview" ? "0.2.1-preview" : "0.2.1";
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
const notice = formatNotice(statement, product, version);
type Prepared = Awaited<ReturnType<typeof prepareNotice>>;

async function start() {
  // Keep interactive controls off-screen while the bundled CJK font is still blank.
  const typeface = document.fonts.load('400 16px "DDH Sans"', "白日梦酒店").catch(() => []);
  const ready = Promise.race([
    typeface,
    new Promise<void>((resolve) => window.setTimeout(resolve, 4000)),
  ]);
  if (native) preferences = await post("preferences").catch(() => ({}));
  const prepared = await prepareNotice(product, version, notice);
  await ready;
  return prepared;
}

export {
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
