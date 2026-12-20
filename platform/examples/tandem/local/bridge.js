// Minimal local backend boundary module for protocol 5 programs.
export function connect() {
  return { state: {} };
}
export function handle(request) {
  return { ok: true, request: request ?? null };
}
