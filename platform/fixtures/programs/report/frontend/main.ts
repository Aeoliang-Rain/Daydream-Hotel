export function visit(request: { name: string; input: { topic: string } }) {
  if (request.name !== "report.show") throw Error("UNSUPPORTED");
  return { state: { topic: request.input.topic }, value: { page: "summary" } };
}
export function view(state: { topic?: string }) {
  return {
    title: "报表摘要",
    text: state.topic ? `本次主题 · ${state.topic}` : "请从梦境助手打开报表",
    actions: [],
  };
}
