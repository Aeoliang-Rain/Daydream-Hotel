import { useEffect, useRef } from "react";
import { cleanMarkdown } from "./sanitize";
export function Markdown({ value }: { value: string }) {
  const node = useRef<HTMLDivElement>(null);
  useEffect(() => {
    node.current?.replaceChildren(cleanMarkdown(value));
  }, [value]);
  return (
    <div
      ref={node}
      className="break-words text-sm [&_a]:underline [&_pre]:overflow-auto [&_pre]:bg-secondary [&_pre]:p-3 [&_blockquote]:border-l [&_blockquote]:pl-3"
    />
  );
}
