export function bytes(n: number) {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < units.length - 1) {
    i++;
    v /= 1024;
  }
  return `${v.toLocaleString("zh-CN", { maximumFractionDigits: 2 })} ${units[i]}`;
}
