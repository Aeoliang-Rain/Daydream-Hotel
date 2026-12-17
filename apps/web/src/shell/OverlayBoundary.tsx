import { Component, type ReactNode } from "react";

/** A failed portal must not unmount the composer or discard a draft. */
export class OverlayBoundary extends Component<{ children: ReactNode; name: string }> {
  override state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  override render() {
    if (!this.state.failed) return this.props.children;
    return (
      <button
        type="button"
        className="rounded-md bg-card p-2 text-sm text-foreground"
        onClick={() => this.setState({ failed: false })}
      >
        {this.props.name}加载失败，点此重试
      </button>
    );
  }
}
