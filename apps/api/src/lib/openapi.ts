import { ApiErrorEnvelopeSchema } from "@daydream/contracts";
import { OpenAPIHono } from "@hono/zod-openapi";
import type { ApiEnv } from "../types.js";

export function createOpenApiRouter() {
  return new OpenAPIHono<ApiEnv>({
    defaultHook: (result, c) => {
      if (!result.success) {
        const firstIssue = result.error.issues[0];
        const pathLabel = firstIssue?.path.length ? `${firstIssue.path.join(".")}: ` : "";
        return c.json(
          {
            ok: false as const,
            error: {
              code: "VALIDATION_FAILED" as const,
              message: `${pathLabel}${firstIssue?.message ?? "请求参数未通过契约校验"}`,
              details: {
                issues: result.error.issues.map((i) => ({
                  path: i.path,
                  message: i.message,
                  code: i.code,
                })),
              },
            },
          },
          400,
        );
      }
      return undefined;
    },
  });
}

export const openApiErrorResponses = {
  413: {
    description: "传输或业务数据超限",
    content: { "application/json": { schema: ApiErrorEnvelopeSchema } },
  },
  429: {
    description: "请求过于频繁",
    headers: {
      "Retry-After": { description: "等待秒数", schema: { type: "integer" as const, minimum: 1 } },
    },
    content: { "application/json": { schema: ApiErrorEnvelopeSchema } },
  },
  400: {
    description: "请求参数校验失败",
    content: {
      "application/json": { schema: ApiErrorEnvelopeSchema },
    },
  },
  401: {
    description: "未登录或会话已失效",
    content: {
      "application/json": { schema: ApiErrorEnvelopeSchema },
    },
  },
  403: {
    description: "无权限或邀请码无效",
    content: {
      "application/json": { schema: ApiErrorEnvelopeSchema },
    },
  },
  404: {
    description: "资源不存在",
    content: {
      "application/json": { schema: ApiErrorEnvelopeSchema },
    },
  },
  409: {
    description: "乐观锁版本冲突或唯一键重复",
    content: {
      "application/json": { schema: ApiErrorEnvelopeSchema },
    },
  },
};
