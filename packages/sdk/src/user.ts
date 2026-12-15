import type { CurrentUserDto } from "@daydream/contracts";
import { getRuntimeState } from "./runtime.js";

/** Current authenticated member helpers. */
export const user = {
  /** Returns the current authenticated member. */
  getCurrentUser(): CurrentUserDto {
    return getRuntimeState().user;
  },
};
