import type { Account } from "../../../platform/sdk/src/client";
import { Creator } from "./Creator";
import { DelegatedRecovery, History } from "./RecoveryPanel";

type Run = (fn: () => Promise<unknown>) => void;

export function StudioView({
  me,
  page,
  run,
}: {
  me: Account;
  page: number;
  run: Run;
}) {
  return (
    <>
      {page === 0 && <DelegatedRecovery run={run} />}
      <Creator
        key={JSON.stringify([me.instance, me.id, me.context])}
        hotel={me.instance}
        debug={page === 1}
        run={run}
        history={(dream) => <History key={dream} dream={dream} run={run} />}
      />
    </>
  );
}
