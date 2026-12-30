import { Input } from "@fluentui/react-components";
import { useEffect, useState } from "react";

type Props = {
  value: number;
  min: number;
  max: number;
  name?: string;
  ariaLabel: string;
  onChange?: (next: number) => void;
};

export function NumberStepper({ value, min, max, name, ariaLabel, onChange }: Props) {
  const [text, setText] = useState(String(value));
  const [editing, setEditing] = useState(false);
  useEffect(() => {
    if (!editing && onChange) setText(String(value));
  }, [editing, value, onChange]);
  return (
    <Input
      type="number"
      name={name}
      required
      min={min}
      max={max}
      step={1}
      aria-label={ariaLabel}
      value={text}
      onFocus={() => setEditing(true)}
      onChange={(_, { value: raw }) => {
        setText(raw);
        const n = Number(raw);
        if (raw && Number.isSafeInteger(n) && n >= min && n <= max) onChange?.(n);
      }}
      onBlur={() => {
        setEditing(false);
        const n = Number(text);
        if (!text || !Number.isSafeInteger(n)) return;
        const next = Math.min(max, Math.max(min, n));
        setText(String(next));
        if (next !== value) onChange?.(next);
      }}
    />
  );
}
