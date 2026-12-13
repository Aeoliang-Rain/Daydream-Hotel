import { zxcvbn, zxcvbnOptions } from "@zxcvbn-ts/core";
import { adjacencyGraphs, dictionary } from "@zxcvbn-ts/language-common";
import { dictionary as english, translations } from "@zxcvbn-ts/language-en";

zxcvbnOptions.setOptions({
  dictionary: { ...dictionary, ...english },
  graphs: adjacencyGraphs,
  translations,
  maxLength: 128,
});

export function checkPasswordBounds(
  password: string,
  { minCodeUnits = 8, maxCodeUnits = 128, maxUtf8Bytes = 512 } = {},
) {
  return (
    password.length >= minCodeUnits &&
    password.length <= maxCodeUnits &&
    new TextEncoder().encode(password).length <= maxUtf8Bytes
  );
}
export function strongPassword(
  password: string,
  username: string,
  displayName: string,
  appName = "Daydream Hotel",
) {
  if (!checkPasswordBounds(password)) return false;
  const inputs = [username, displayName, "daydream", "hotel", "daydreamhotel", appName]
    .flatMap((v) => [v, ...v.split(/[^\p{L}\p{N}]+/u)])
    .filter(Boolean);
  return zxcvbn(password, inputs).score >= 3;
}
