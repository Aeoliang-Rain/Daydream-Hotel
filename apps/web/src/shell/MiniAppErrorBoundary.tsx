import { Button, Card } from "@daydream/ui";
import {
  WarningRegular as AlertTriangle,
  ArrowCounterclockwiseRegular as RotateCcw,
} from "@fluentui/react-icons";
import { Component, type ErrorInfo, type ReactNode } from "react";

interface Props {
  appName: string;
  children: ReactNode;
}

interface State {
  error: Error | null;
}

/**
 * 宿主错误边界隔离（DH-SPEC-00 section 4）：
 * 单个小程序模块抛出运行时异常时，仅在工作区渲染优雅重置卡片，绝不影响顶部 32px 返回胶囊与大堂导航。
 */
export class MiniAppErrorBoundary extends Component<Props, State> {
  public override state: State = { error: null };

  public static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  public override componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error(`[MiniAppErrorBoundary:${this.props.appName}]`, error, info);
  }

  private handleReset = () => {
    this.setState({ error: null });
  };

  public override render() {
    if (this.state.error) {
      return (
        <div className="mx-auto max-w-lg py-10">
          <Card className="flex flex-col items-center gap-3 p-8 text-center">
            <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-secondary text-destructive">
              <AlertTriangle width={24} height={24} />
            </div>
            <div className="space-y-1">
              <h2 className="text-sm font-semibold">小程序「{this.props.appName}」运行遇到异常</h2>
              <p className="text-xs text-muted-foreground">
                宿主已隔离本次模块错误，右上角胶囊与大堂数据不受影响。
              </p>
            </div>
            <pre className="max-w-full overflow-x-auto rounded-md bg-secondary px-3 py-2 font-mono text-xs text-muted-foreground">
              {this.state.error.message || "Unknown module runtime error"}
            </pre>
            <Button type="button" onClick={this.handleReset} className="mt-1">
              <RotateCcw width={14} height={14} />
              <span>重新挂载该小程序</span>
            </Button>
          </Card>
        </div>
      );
    }

    return this.props.children;
  }
}
