export type State = { playing: boolean; plays: number };
export function connect() {
  return { call: { name: "music.status", version: 1, input: {} } };
}
export function interact(id: string) {
  return { call: { name: "music." + id, version: 1, input: {} } };
}
export function receive(reply: { value: State }) {
  return { state: reply.value };
}
