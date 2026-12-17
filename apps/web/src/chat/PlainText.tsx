import { Fragment } from "react";

export function PlainText({ value }: { value: string }) {
  const parts = value.split(/(https:\/\/[^\s]+|mailto:[^\s]+)/gi);
  let offset = 0;
  return (
    <div className="whitespace-pre-wrap break-words text-sm text-foreground">
      {parts.map((part) => {
        const key = `${offset}:${part}`;
        offset += part.length;
        return /^(https:\/\/|mailto:)/i.test(part) ? (
          <a
            key={key}
            href={part}
            target="_blank"
            rel="noopener noreferrer"
            referrerPolicy="no-referrer"
            className="underline"
          >
            {part}
          </a>
        ) : (
          <Fragment key={key}>{part}</Fragment>
        );
      })}
    </div>
  );
}
