import { Button, Card, toast } from "@daydream/ui";
import { LightbulbRegular } from "@fluentui/react-icons";

export default function Room() {
  return (
    <Card className="p-4">
      <LightbulbRegular aria-hidden="true" />
      <h1 className="text-lg font-semibold">欢迎来到新房间</h1>
      <Button onClick={() => toast.success("通知已送达")}>试发通知</Button>
    </Card>
  );
}
