import { Button, Field, Input } from "@fluentui/react-components";
import type { Ref } from "react";
import type { ViewModel } from "../../../platform/sdk/src/program";

type Props = {
  screen: ViewModel;
  selected: string;
  input: Ref<HTMLInputElement>;
  disabled: boolean;
  readOnly: boolean;
  actionsDisabled?: boolean;
  onAction: (id: string, trusted: boolean) => void;
} & (
  | { mode: "runtime"; onPrivateInput: () => void; onDraftChange: (dirty: boolean) => void }
  | { mode: "preview" }
);

/** One renderer for verified views. Only the live host can mark a surface for assistance. */
export function ProgramSurface(props: Props) {
  const { screen, selected, input, disabled, readOnly, onAction } = props;
  const runtime = props.mode === "runtime";
  return (
    <section
      data-public-display={runtime ? "" : undefined}
      hidden={!runtime && disabled}
      aria-busy={!runtime ? readOnly : undefined}
      onPasteCapture={runtime ? (e) => e.preventDefault() : undefined}
      onDropCapture={runtime ? (e) => e.preventDefault() : undefined}
      onInputCapture={props.mode === "runtime" ? props.onPrivateInput : undefined}
      className={screen.size === "large" ? "stack largeDisplay" : "stack"}
    >
      <h2>{screen.title}</h2>
      <p style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{screen.text}</p>
      {screen.input && (
        <Field label={screen.input.label}>
          <Input
            disabled={disabled}
            key={`${selected}-${screen.input.revision}`}
            ref={input}
            maxLength={screen.input.limit}
            readOnly={readOnly}
            // A state update during input capture can restore Fluent's old
            // value before its change handler processes the first character.
            onChange={
              props.mode === "runtime" ? (_, data) => props.onDraftChange(!!data.value) : undefined
            }
            autoComplete="off"
          />
        </Field>
      )}
      <div className="row">
        {screen.actions.map((a) => (
          <Button
            key={a.id}
            disabled={disabled || readOnly || props.actionsDisabled}
            onClick={(e) => onAction(a.id, e.nativeEvent.isTrusted)}
          >
            {a.label}
          </Button>
        ))}
      </div>
    </section>
  );
}
