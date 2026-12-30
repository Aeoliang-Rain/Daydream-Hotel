import type { Transport } from "./host.js";

export type ProtocolStatus = "held" | "default";
export type ProtocolOperation = "hold" | "release";
export interface ProtocolPolicy {
  current: number;
  revision: number;
  items: {
    protocol: number;
    status: ProtocolStatus;
    enabled: boolean;
    available: boolean;
  }[];
}
export interface ProtocolReview {
  protocol: number;
  revision: number;
  operation: ProtocolOperation;
  from: ProtocolStatus;
  to: ProtocolStatus;
  versions: number;
  travelers: number;
  confirmation: string;
  items: {
    dream: string;
    title: string;
    version: string;
    digest: string;
    current: boolean;
    travelers: number;
  }[];
}
/** Instance administrators only. The server binds confirmation to the exact preview. */
export function protocolPolicy(call: Transport) {
  return {
    read: () => call<ProtocolPolicy>("protocolPolicy"),
    preview: (protocol: number, operation: ProtocolOperation, revision: number, offset = 0) =>
      call<ProtocolReview>("previewProtocol", {
        protocol,
        operation,
        revision,
        ...(offset ? { offset } : {}),
      }),
    confirm: ({ protocol, revision, operation, confirmation }: ProtocolReview) => {
      return call<ProtocolPolicy>("setProtocol", {
        protocol,
        revision,
        operation,
        confirmation,
        confirm: true,
      });
    },
  };
}
