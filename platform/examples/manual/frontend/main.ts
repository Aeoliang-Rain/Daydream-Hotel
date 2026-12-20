const pages = [
  ["出发之前", "在我的美梦里整理收藏。"],
  ["入住之后", "在梦境大厅按类型查找梦境。"],
];
type State = { section?: number };
export function view({ section }: State) {
  if (section === 0 || section === 1) {
    const [title, text] = pages[section];
    return { title, text, actions: [{ id: "contents", label: "回到目录" }] };
  }
  const actions = pages.map(([label], index) => ({ id: String(index), label }));
  return { title: "旅者手册", text: "选择想了解的章节", actions };
}
export function interact(id: string) {
  return { state: id === "contents" ? {} : { section: Number(id) } };
}
