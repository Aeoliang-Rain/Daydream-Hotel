import DOMPurify from "dompurify";
import hljs from "highlight.js/lib/core";
import css from "highlight.js/lib/languages/css";
import javascript from "highlight.js/lib/languages/javascript";
import json from "highlight.js/lib/languages/json";
import typescript from "highlight.js/lib/languages/typescript";
import xml from "highlight.js/lib/languages/xml";
import { Marked } from "marked";

for (const [lang, definition] of Object.entries({ javascript, typescript, json, css, xml }))
  hljs.registerLanguage(lang, definition);
const encodeText = (s: string) =>
  s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
const parser = new Marked({
  renderer: {
    html: () => "",
    image: ({ text }) => encodeText(text),
    code: ({ text, lang }) => {
      const value =
        lang && hljs.getLanguage(lang)
          ? hljs.highlight(text, { language: lang }).value
          : encodeText(text);
      return `<pre><code>${value}</code></pre>`;
    },
  },
});
export function cleanMarkdown(markdown: string) {
  const output = parser.parse(markdown, { async: false });
  const fragment = DOMPurify.sanitize(output, {
    RETURN_DOM_FRAGMENT: true,
    ALLOW_DATA_ATTR: false,
    ALLOW_ARIA_ATTR: false,
    ALLOWED_TAGS: [
      "p",
      "h1",
      "h2",
      "h3",
      "h4",
      "strong",
      "em",
      "del",
      "ol",
      "ul",
      "li",
      "br",
      "hr",
      "blockquote",
      "a",
      "pre",
      "span",
      "code",
      "table",
      "tr",
      "thead",
      "tbody",
      "td",
      "th",
    ],
    ALLOWED_ATTR: ["href", "class"],
    ALLOWED_URI_REGEXP: /^(?:https:\/\/|mailto:)/i,
  });
  if (!fragment) return document.createDocumentFragment();
  for (const link of fragment.querySelectorAll("a")) {
    if (!/^(https:\/\/|mailto:)/i.test(link.getAttribute("href") ?? ""))
      link.removeAttribute("href");
    link.rel = "noopener noreferrer";
    link.referrerPolicy = "no-referrer";
    link.target = "_blank";
  }
  return fragment;
}
