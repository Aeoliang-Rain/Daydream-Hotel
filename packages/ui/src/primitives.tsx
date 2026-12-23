import {
  Caption1,
  Avatar as FluentAvatar,
  Badge as FluentBadge,
  Button as FluentButton,
  Card as FluentCard,
  CardHeader as FluentCardHeader,
  Input as FluentInput,
  Textarea as FluentTextarea,
  SkeletonItem,
  Subtitle2,
} from "@fluentui/react-components";
import { AddRegular, SubtractRegular } from "@fluentui/react-icons";
import { type ComponentProps, type HTMLAttributes, forwardRef, useEffect, useState } from "react";
import { cn } from "./utils.js";
export {
  Accordion,
  AccordionHeader,
  AccordionItem,
  AccordionPanel,
  Body1,
  Body2,
  Caption1,
  Caption2,
  Divider,
  DrawerBody,
  DrawerHeader,
  DrawerHeaderTitle,
  Field,
  InlineDrawer,
  Link,
  MessageBar,
  MessageBarActions,
  MessageBarBody,
  MessageBarTitle,
  OverlayDrawer,
  Persona,
  ProgressBar,
  Spinner,
  Subtitle1,
  Subtitle2,
  Switch,
  Tab,
  TabList,
  Title2,
  Title3,
  Tooltip,
} from "@fluentui/react-components";
const appearances = {
  default: "primary",
  secondary: "secondary",
  outline: "outline",
  ghost: "subtle",
  accent: "primary",
  destructive: "primary",
} as const;
export type ButtonProps = React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: keyof typeof appearances;
  size?: "icon" | "sm" | "lg" | "default";
};
export const Button = forwardRef<HTMLButtonElement, ButtonProps>(
  ({ variant = "default", size = "default", className, ...props }, ref) => (
    <FluentButton
      ref={ref}
      appearance={appearances[variant]}
      size={size === "lg" ? "large" : size === "sm" ? "small" : "medium"}
      className={cn(
        "gap-1.5",
        size === "icon" && "dh-icon-button",
        variant === "destructive" && "dh-danger",
        className,
      )}
      {...props}
    />
  ),
);
export const Card = FluentCard;
export const CardTitle = Subtitle2;
export const CardDescription = Caption1;
export function CardContent(props: HTMLAttributes<HTMLDivElement>) {
  return <div {...props} />;
}
export function CardHeader({ children, ...props }: HTMLAttributes<HTMLDivElement>) {
  return <FluentCardHeader {...props} header={<div className="space-y-1">{children}</div>} />;
}
export { CardFooter } from "@fluentui/react-components";
export const Input: React.ForwardRefExoticComponent<
  React.ComponentPropsWithoutRef<typeof FluentInput> & React.RefAttributes<HTMLInputElement>
> = forwardRef<HTMLInputElement, React.ComponentPropsWithoutRef<typeof FluentInput>>(
  ({ className, ...props }, ref) => (
    <FluentInput ref={ref} className={cn("w-full", className)} {...props} />
  ),
);
export const Textarea = FluentTextarea;
export function NumberStepper({
  value,
  onChange,
  step = 1,
  min = 0,
  max = 1_000_000,
  ariaLabel = "数值调节",
  className,
}: {
  value: number;
  onChange: (next: number) => void;
  step?: number;
  min?: number;
  max?: number;
  ariaLabel?: string;
  className?: string;
}) {
  const clamp = (v: number) => Math.min(max, Math.max(min, Number.isFinite(v) ? v : min));
  const [draft, setDraft] = useState(() => String(value));
  const [editing, setEditing] = useState(false);

  useEffect(() => {
    if (!editing) setDraft(String(value));
  }, [value, editing]);

  const commit = (raw: string) => {
    const parsed = Number.parseFloat(raw);
    const next = clamp(Number.isNaN(parsed) ? min : parsed);
    setDraft(String(next));
    if (next !== value) onChange(next);
  };

  const adjust = (delta: number) => {
    const next = clamp(Number((value + delta).toFixed(2)));
    setDraft(String(next));
    onChange(next);
  };

  return (
    <div className={cn("inline-flex items-center gap-2", className)}>
      <Button
        type="button"
        variant="secondary"
        size="icon"
        aria-label={`减少${ariaLabel}`}
        disabled={value <= min}
        onClick={() => adjust(-step)}
      >
        <SubtractRegular />
      </Button>
      <Input
        type="number"
        aria-label={ariaLabel}
        value={draft}
        min={min}
        max={max}
        onFocus={() => setEditing(true)}
        onChange={(e) => {
          const raw = e.target.value;
          setDraft(raw);
          if (raw.trim() === "") return;
          const parsed = Number.parseFloat(raw);
          if (Number.isFinite(parsed) && parsed >= min && parsed <= max) {
            onChange(parsed);
          }
        }}
        onBlur={(e) => {
          setEditing(false);
          commit(e.target.value);
        }}
        onKeyDown={(e) => {
          if (e.key === "Enter") {
            commit(draft);
          }
        }}
        className="h-11 w-24 text-center text-sm font-semibold tabular-nums"
      />
      <Button
        type="button"
        variant="secondary"
        size="icon"
        aria-label={`增加${ariaLabel}`}
        disabled={value >= max}
        onClick={() => adjust(step)}
      >
        <AddRegular />
      </Button>
    </div>
  );
}

export function Badge({
  variant = "secondary",
  mono,
  className,
  children,
}: {
  variant?: "secondary" | "outline" | "accent";
  mono?: boolean;
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <FluentBadge
      color={variant === "accent" ? "brand" : "informative"}
      appearance={variant === "outline" ? "outline" : "tint"}
      className={cn("gap-1", mono && "font-mono", className)}
    >
      {children}
    </FluentBadge>
  );
}
export function Skeleton({ className }: HTMLAttributes<HTMLDivElement>) {
  return <SkeletonItem className={className} />;
}
export function Avatar({
  displayName,
  avatarUrl,
  size = "md",
  className,
}: {
  displayName: string;
  avatarUrl?: string | null;
  size?: "xs" | "sm" | "md" | "lg";
  className?: string;
}) {
  return (
    <FluentAvatar
      className={className}
      name={displayName}
      size={({ xs: 20, sm: 28, md: 32, lg: 48 } as const)[size]}
      image={avatarUrl ? { src: avatarUrl } : undefined}
    />
  );
}
