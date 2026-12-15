import { useCurrentUser, useKV } from "@daydream/sdk/react";
import { Button, Card, toast } from "@daydream/ui";
import { LightbulbRegular } from "@fluentui/react-icons";

export default function Room() {
  const user = useCurrentUser();
  const visits = useKV<number>("visit-count", { defaultValue: 0, useCas: true });

  async function handleGreet() {
    try {
      await visits.setValue(visits.value + 1);
      toast.success("通知已送达");
    } catch {
      toast.error("保存失败，请稍后重试");
    }
  }

  return (
    <Card className="grid gap-3 p-4">
      <LightbulbRegular aria-hidden="true" />
      <h1 className="text-lg font-semibold">欢迎来到新房间</h1>
      <p className="text-sm">当前成员：{user.displayName}</p>
      <p className="text-sm">已保存次数：{visits.value}</p>
      <Button disabled={visits.isLoading || visits.isSaving} onClick={() => void handleGreet()}>
        试发通知
      </Button>
    </Card>
  );
}
