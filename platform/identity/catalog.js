// The independent identity page owns the form. No account session, CSRF
// value, private gateway address or arbitrary request route enters this page.
const words = {
  id: "编号", uid: "系统用户编号", user_id: "用户编号", name: "名称", given_name: "名",
  family_name: "姓", email: "邮箱", email_verified: "邮箱已验证", language: "语言",
  password: "新密码", username: "系统用户名", preferred_username: "首选用户名",
  user_expires: "账号到期时间", roles: "角色", groups: "用户组", group: "用户组",
  role: "角色名", meta: "元数据", user_values: "个人资料", user_editable: "允许用户编辑",
  phone: "电话", zip: "邮编", street: "街道", city: "城市", country: "国家或地区", tz: "时区",
  birthdate: "出生日期", expose_email: "公开邮箱", custom_triples: "自定义三元组",
  file: "图片文件", picture_id: "头像编号", force_overwrite: "允许覆盖", otp_id: "验证方式编号",
  device_id: "设备编号", enabled: "启用", desc: "说明", values: "属性值", value: "值",
  default_value: "默认值", put: "写入字段", del: "移除字段", ty: "搜索对象", typ: "类型",
  idx: "匹配字段", q: "关键词", limit: "数量上限", search: "搜索内容", client_id: "客户端编号",
  client_uri: "客户端主页", client_secret: "客户端密钥", confidential: "保密客户端",
  consent: "授权说明", redirect_uri: "回调地址", redirect_uris: "回调地址列表",
  post_logout_redirect_uris: "退出后的跳转地址", allowed_origins: "允许的来源",
  default_aud: "默认受众", flows_enabled: "启用的授权流程", access_token_alg: "访问令牌算法",
  id_token_alg: "身份令牌算法", auth_code_lifetime: "授权码有效秒数",
  access_token_lifetime: "访问令牌有效秒数", scope: "授权范围", scopes: "允许的范围",
  default_scopes: "默认范围", challenges: "挑战方式", force_mfa: "强制多因素验证",
  contacts: "联系人", backchannel_logout_uri: "后台退出地址", restrict_group_prefix: "限制用户组前缀",
  claims: "自定义声明", claims_at_root: "置于根层", allowed_resources: "允许的资源",
  resource: "资源", actor_same_client: "操作者使用同一客户端", scim: "目录同步配置",
  base_uri: "基础地址", bearer_token: "承载令牌", sync_groups: "同步组", group_sync_prefix: "组同步前缀",
  cache_current_hours: "保留旧密钥的小时数", attr_include_access: "写入访问令牌的属性",
  attr_include_id: "写入身份令牌的属性", issuer: "签发者", metadata_url: "发现文档地址",
  authorization_endpoint: "授权地址", token_endpoint: "令牌地址", userinfo_endpoint: "用户信息地址",
  jwks_endpoint: "签名公钥地址", use_pkce: "启用 PKCE", client_secret_basic: "HTTP 基本认证",
  client_secret_post: "表单密钥认证", auto_onboarding: "自动创建账号", auto_link: "自动关联身份",
  hide_login: "隐藏登录选项", admin_claim_path: "管理员声明路径", admin_claim_value: "管理员声明值",
  mfa_claim_path: "多因素声明路径", mfa_claim_value: "多因素声明值", claim_mappings: "声明映射",
  light: "浅色主题", dark: "深色主题", border_radius: "圆角", access: "权限集合",
  exp: "到期时间", secret: "密钥", ip: "IP 地址", from: "起始时间", until: "结束时间",
  level: "级别", latest: "最近条数", scheduled: "计划发送时间", filter_type: "收件人范围",
  filter_value: "筛选条件", content_type: "内容格式", subject: "邮件主题", body: "邮件正文",
  content: "条款内容", is_html: "HTML 格式", opt_until: "接受截止时间", tos_ts: "条款时间戳",
  accept_code: "条款确认码", ns: "命名空间", public: "允许公开访问", key: "键",
  encrypted: "加密存放", hostname: "主机名", gid: "系统组编号", ips: "IP 地址列表",
  aliases: "别名", notes: "说明", local_password_only: "仅允许本机密码", data: "SSH 公钥",
  ts_added: "添加时间戳", shell: "登录 Shell", home_dir: "主目录", length_min: "最短长度",
  length_max: "最长长度", include_lower_case: "最少小写字母", include_upper_case: "最少大写字母",
  include_digits: "最少数字", include_special: "最少特殊字符", valid_days: "有效天数",
  not_recently_used: "不得重复的近期密码数", target_time: "目标耗时（毫秒）", m_cost: "内存开销",
  p_cost: "并行开销", key_id: "加密密钥编号", kid: "签名密钥编号", skip_akp: "略过 AKP",
  skip_okp: "略过 OKP", rfc_9864: "按 RFC 9864 返回", filename: "备份文件名", object: "对象名",
};

const risks = {
  read: "读取身份服务中的现有记录。",
  image: "仅在本窗口显示图片。",
  events: "每次读取最多约三秒的事件。继续查看时需再次验证当前角色。",
  write: "提交将更改身份服务中的记录。请核对账号、目标与字段。",
  remove: "此操作会删除或撤销现有记录，可能中断登录或使数据无法恢复。",
  rotate: "本次将生成或轮换凭据。原凭据可能立即失效，结果仅在本窗口短暂显示。",
  expose: "本窗口将短暂显示敏感内容，请先确认周围环境安全。",
  backup: "备份可能包含全体账号和密钥。请保存到受保护的位置。",
};

const details = {
  "user.replace": "此接口整份替换账号。请先查阅当前资料，填写全部应保留的角色和用户组。局部更改可使用“局部更新用户”。",
  "self.profile": "空白项保持原值。更换邮箱后，请按身份服务发来的邮件完成验证。",
  "self.remove": "身份账号将注销，所有依赖此身份的酒店都可能无法登录。酒店业务数据由各酒店独立处理。",
  "session.all": "所有身份会话将结束，包括本次管理会话。已签发的访问令牌可能仍有效。",
  "encryption.migrate": "只在已备份且目标密钥已正确部署时进行。请保留原密钥直至验证完成。",
  "sign.rotate": "请先确认客户端能刷新公钥。依赖固定签名密钥的服务可能中断。",
  "email.new": "发送后无法撤回，请先核对收件人范围和内容。",
  "policy.hash": "此项在身份服务上执行密码散列基准测试，会消耗计算和内存资源。",
  "provider.lookup": "身份服务将访问填写的 HTTPS 地址。请仅使用可信提供者。",
  "provider.drop": "请先检查关联账号。删除后，依赖此提供者的账号可能无法登录。",
  "client.edit": "核对回调、允许来源、声明、目录同步及强制多因素验证。请保留业务客户端使用的必要配置。",
  "kv.remove": "请先确认已保存需要保留的键、值与访问配置。",
};

function element(root, tag, text = "", cls = "") {
  const node = document.createElement(tag);
  if (text) node.textContent = text;
  if (cls) node.className = cls;
  root.append(node);
  return node;
}

function shape(types, key) {
  if (key.startsWith("?")) return shape(types, key.slice(1));
  if (key.startsWith("*")) return [shape(types, key.slice(1))];
  const value = types[key];
  if (Array.isArray(value)) return value[0];
  if (value) return Object.fromEntries(Object.entries(value).map(([k, t]) => [k, shape(types, t)]));
  if (key === "bool") return false;
  if (/^[iu]\d+$/.test(key)) return 0;
  if (key === "hsl") return [0, 0, 0];
  if (key === "json") return {};
  return "";
}

async function imageBytes(file) {
  if (!file || file.size > 720 * 1024) throw Error();
  const b = new Uint8Array(await file.arrayBuffer());
  let result = "";
  for (let offset = 0; offset < b.length; offset += 4096)
    result += String.fromCharCode(...b.subarray(offset, offset + 4096));
  return btoa(result);
}

function inputField(container, types, name, kind) {
  const optional = kind.startsWith("?");
  const key = kind.replace(/^\?/, "");
  const label = element(container, "label", (words[name] || name) + (optional ? "（可选）" : ""));
  element(label, "small", name);
  const options = key === "bool" ? ["true", "false"] : types[key];
  const array = key.startsWith("*") && key !== "*u8";
  const texts = key === "*String" || key === "*IpAddr";
  const many = array && Array.isArray(types[key.slice(1)]);
  const complex = !texts && !many && (key.startsWith("*") || key === "json" ||
    (types[key] && !Array.isArray(types[key])));
  let field;
  if (Array.isArray(options) || many) {
    field = element(label, "select");
    field.multiple = many;
    if (!many) field.append(new Option("请选择", ""));
    for (const option of many ? types[key.slice(1)] : options)
      field.append(new Option(option === "true" ? "是" : option === "false" ? "否" : option, option));
  } else if (texts || complex || ["content", "body", "custom_triples", "data"].includes(name)) {
    field = element(label, "textarea");
    field.rows = 4;
    field.spellcheck = false;
    if (texts) field.placeholder = "每行填写一项";
    if (complex) {
      field.placeholder = "使用 JSON 填写";
      const helper = element(container, "details");
      element(helper, "summary", "查看字段格式");
      element(helper, "pre", JSON.stringify(shape(types, key), null, 2));
    }
  } else {
    field = element(label, "input");
    if (key === "File") {
      field.type = "file";
      field.accept = "image/png,image/jpeg,image/webp,image/x-icon";
      element(container, "small", "支持 PNG、JPEG、WebP 和 ICO，最大 720 KiB。");
    } else if (/^[iu]\d+$/.test(key)) {
      field.type = "number";
      field.step = "1";
      if (key.startsWith("u")) field.min = "0";
    } else if (["password", "client_secret", "secret", "accept_code"].includes(name)) {
      field.type = "password";
    } else if (name === "email") field.type = "email";
    else field.type = "text";
  }
  field.autocomplete = "off";
  field.required = !optional && !many && !texts;
  return async () => {
    const raw = field.value;
    try {
      if (!raw && optional) return undefined;
      if (!raw && !many && !texts) throw Error();
      if (key === "File") return await imageBytes(field.files[0]);
      if (texts) return raw.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      if (many) return Array.from(field.selectedOptions, (o) => o.value);
      if (complex) return JSON.parse(raw);
      if (key === "bool") return raw === "true";
      if (/^[iu]\d+$/.test(key)) {
        const parsed = Number(raw);
        if (!Number.isSafeInteger(parsed) || (key.startsWith("u") && parsed < 0)) throw Error();
        return parsed;
      }
      return raw;
    } catch {
      field.setAttribute("aria-invalid", "true");
      window.setTimeout(() => field.focus());
      throw Error("请检查“" + (words[name] || name) + "”的值和格式。");
    }
  };
}

function values(root, data) {
  if (Array.isArray(data)) {
    element(root, "small", "共 " + data.length + " 项");
    for (const [index, item] of data.entries()) {
      const record = element(root, "details");
      const label = [item?.name, item?.email, item?.label, item?.id, item?.key]
        .find((v) => typeof v === "string");
      element(record, "summary", label || "第 " + (index + 1) + " 项");
      element(record, "pre", JSON.stringify(item, null, 2));
    }
  } else if (data && typeof data === "object") {
    const table = element(root, "dl");
    for (const [key, value] of Object.entries(data)) {
      element(table, "dt", words[key] || key);
      element(table, "dd", typeof value === "string" ? value : JSON.stringify(value, null, 2));
    }
  } else if (data !== null) element(root, "pre", String(data));
}

async function showImage(root, data) {
  const bytes = Uint8Array.from(atob(data.content), (c) => c.charCodeAt(0));
  const image = await createImageBitmap(new Blob([bytes], { type: data.type }));
  try {
    const canvas = element(root, "canvas");
    const ratio = Math.min(1, 400 / Math.max(image.width, image.height));
    canvas.width = Math.max(1, Math.round(image.width * ratio));
    canvas.height = Math.max(1, Math.round(image.height * ratio));
    canvas.getContext("2d").drawImage(image, 0, 0, canvas.width, canvas.height);
  } finally {
    image.close();
  }
}

export function identityTools({ host, view, post, send, run, report, close }) {
  let generation = 0;
  let expiry;
  let writer;

  function clear() {
    generation++;
    window.clearTimeout(expiry);
    host.replaceChildren();
    writer?.abort().catch(() => {});
    writer = undefined;
  }

  function button(parent, title, click, cls = "more") {
    const node = element(parent, "button", title, cls);
    node.type = "button";
    node.onclick = () => run(click);
    return node;
  }

  async function open(scope, initial) {
    const before = generation;
    const response = await post({ action: "tools", scope });
    if (generation !== before || host.closest("#account")?.hidden) return;
    if (response.result !== "tools" || !response.actions.length) throw Error();
    view("tools");
    clear();
    const turn = generation;
    const mounted = () => turn === generation && !host.hidden;
    const title = element(host, "h2", scope === "admin" ? "高级身份管理" : "个人身份设置");
    title.tabIndex = -1;
    const guide = element(host, "details");
    element(guide, "summary", "身份服务与接口说明");
    element(guide, "p", "按 Rauthy " + response.version + " 的接口执行。功能受当前角色和实例配置约束，结果不会写入酒店业务页面。");
    element(guide, "p", "时间戳请使用上游规定的单位。空白可选项通常省略。提交整份替换操作前请先查看当前记录。");
    const search = element(host, "input");
    search.type = "search";
    search.placeholder = "按功能、分组或接口查找";
    search.setAttribute("aria-label", search.placeholder);
    const nav = element(host, "select");
    nav.setAttribute("aria-label", "身份管理功能");
    const panel = element(host, "div", "", "identityForm");

    function unlock() {
      nav.hidden = false;
      search.hidden = false;
    }

    function viewResult(answer, operation) {
      if (!mounted()) return;
      window.clearTimeout(expiry);
      if (answer.result === "closed") {
        close();
        return;
      }
      if (answer.result !== "toolResult") throw Error();
      panel.replaceChildren();
      unlock();
      element(panel, "h3", answer.title);
      if (operation.key === "self.deleteCheck") {
        report(answer.data?.available ? "允许申请注销账号，尚未执行注销。" : "此账号当前不能自助注销。", answer.data?.available === true);
      } else if (operation.key === "provider.linked") {
        report(answer.status === 406 ? "仍有账号关联此提供者，请先处理绑定。" : "未查到关联账号。", answer.status === 200);
      } else if (operation.key === "system.health" && answer.status === 500) {
        report("身份服务报告异常，请检查数据库与缓存。");
      } else {
        const message = answer.status === 202
          ? "身份服务已接受请求。请按提示检查邮件或稍后核对结果。"
          : "身份服务已确认。";
        report(message, true);
      }
      if (answer.sensitive) {
        element(panel, "p", "敏感内容将在 30 秒后清除。切换页面也会清除。", "toolWarning");
        expiry = window.setTimeout(() => {
          if (!mounted()) return;
          panel.replaceChildren();
          report("敏感内容已清除。", true);
          render(operation);
        }, 30000);
      }
      if (answer.effect === "image") {
        void showImage(panel, answer.data).catch(() => report("无法显示此图片。"));
      } else values(panel, answer.data);
      button(panel, answer.sensitive ? "立即清除" : "返回操作", () => render(operation));
    }

    async function commit(operation, form, id) {
      if (!mounted()) return;
      const payload = { action: "tool", form, confirmation: id };
      if (operation.effect !== "backup") {
        viewResult(await post(payload), operation);
        return;
      }
      if (!window.showSaveFilePicker) {
        report("此窗口不支持流式文件保存，请通过具备安全文件保存能力的外置浏览器登录。");
        return;
      }
      let handle;
      try {
        handle = await window.showSaveFilePicker({ suggestedName: "identity-backup.bin" });
      } catch {
        report("未选择备份保存位置。");
        return;
      }
      if (!mounted()) return;
      const reply = await send("hotel/account", payload);
      if (reply.status !== 200 || reply.headers.get("content-type") !== "application/octet-stream")
        throw Error(String(reply.status));
      if (!mounted()) {
        await reply.body.cancel();
        return;
      }
      writer = new AbortController();
      try {
        await reply.body.pipeTo(await handle.createWritable(), { signal: writer.signal });
      } finally {
        writer = undefined;
      }
      if (!mounted()) return;
      render(operation);
      report("备份已保存。请按恢复流程验证文件。", true);
    }

    function review(operation, form, approval) {
      panel.replaceChildren();
      search.hidden = true;
      nav.hidden = true;
      element(panel, "h3", "请核对 · " + approval.title);
      element(panel, "p", details[operation.key] || risks[approval.effect], "toolWarning");
      values(panel, approval.target);
      values(panel, approval.changes);
      element(panel, "small", "不回显密钥、密码、文件或受保护的字段内容。");
      if (typeof approval.count === "number")
        element(panel, "small", "已核对当前列表，共 " + approval.count + " 项。");
      if (approval.effect === "remove") {
        const title = element(panel, "label", "输入“" + approval.title + "”确认");
        const phrase = element(title, "input");
        phrase.autocomplete = "off";
        phrase.dataset.confirmation = "true";
      }
      const cancel = button(panel, "取消", () => open(scope, operation.key));
      button(panel, "确认" + approval.title, async () => {
        const phrase = panel.querySelector("[data-confirmation]");
        if (phrase && phrase.value !== approval.title) {
          report("请输入上方完整操作名称。");
          return;
        }
        await commit(operation, form, approval.id);
      }, "primary");
      cancel.focus();
      report("本次确认将在 " + approval.remaining + " 秒内失效。", true);
      expiry = window.setTimeout(() => {
        if (!mounted() || writer) return;
        render(operation);
        report("确认已过期，请重新核对。");
      }, approval.remaining * 1000);
    }

    function render(operation) {
      window.clearTimeout(expiry);
      panel.replaceChildren();
      unlock();
      if (!operation) {
        element(panel, "p", "没有匹配的功能。");
        return;
      }
      element(panel, "h3", operation.title);
      const help = element(panel, "details");
      element(help, "summary", "查看此操作使用的接口");
      element(help, "code", operation.method + " /auth/v1" + operation.path);
      element(panel, "p", details[operation.key] || risks[operation.effect]);
      const routes = new Map();
      for (const [, key] of operation.path.matchAll(/\{(\w+)\}/g))
        if (key !== "self") routes.set(key, inputField(panel, response.types, key, "String"));
      const body = new Map();
      for (const [key, kind] of Object.entries(response.types[operation.shape] || {}))
        body.set(key, inputField(panel, response.types, key, kind));
      const read = ["read", "image", "events"].includes(operation.effect);
      button(panel, read ? "查看" : "核对操作", async () => {
        const form = { key: operation.key, target: {}, data: {} };
        try {
          for (const [k, get] of routes) form.target[k] = await get();
          for (const [k, get] of body) {
            const v = await get();
            if (v !== undefined) form.data[k] = v;
          }
        } catch (e) {
          report(e.message);
          return;
        }
        const reply = await post({ action: "tool", form });
        if (!mounted()) return;
        if (reply.result === "reviewTool") review(operation, form, reply);
        else viewResult(reply, operation);
      }, "primary");
      report("", true);
    }

    function populate(selected) {
      nav.replaceChildren();
      const term = search.value.trim().toLowerCase();
      const groups = new Map();
      for (const operation of response.actions) {
        const text = [operation.group, operation.title, operation.key, operation.path].join(" ");
        if (!text.toLowerCase().includes(term)) continue;
        if (!groups.has(operation.group)) {
          const group = element(nav, "optgroup");
          group.label = operation.group;
          groups.set(operation.group, group);
        }
        const item = new Option(operation.title, operation.key);
        groups.get(operation.group).append(item);
        if (item.value === selected) item.selected = true;
      }
      nav.onchange();
    }
    nav.onchange = () => render(response.actions.find((op) => op.key === nav.value));
    search.oninput = () => populate(nav.value);
    populate(initial);
    title.focus();
  }

  return { open, clear };
}
