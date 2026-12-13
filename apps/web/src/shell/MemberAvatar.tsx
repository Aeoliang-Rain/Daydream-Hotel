import { retainAuthenticatedAsset } from "@daydream/sdk/host";
import { Avatar } from "@daydream/ui";
import { type ComponentProps, useEffect, useState } from "react";
export function MemberAvatar({
  avatarUrl,
  callerScope = "shell",
  sandboxGeneration,
  ...rest
}: ComponentProps<typeof Avatar> & { callerScope?: string; sandboxGeneration?: number }) {
  const [image, set] = useState<{ path: string; scope: string; url: string | null }>();
  const scope = `${callerScope}@${sandboxGeneration ?? 0}`;
  useEffect(() => {
    if (!avatarUrl) return;
    return retainAuthenticatedAsset(avatarUrl, (url) => set({ path: avatarUrl, scope, url }), {
      callerScope,
      sandboxGeneration,
    });
  }, [avatarUrl, scope, callerScope, sandboxGeneration]);
  const url = image && image.path === avatarUrl && image.scope === scope ? image.url : null;
  return <Avatar key={url} {...rest} avatarUrl={url} />;
}
