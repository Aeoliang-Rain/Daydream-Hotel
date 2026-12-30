"""Real Courier UI on a disposable HTTPS browser-backend hotel.

See check-sealed-ui.md for the two-account fixture. This test changes device
trust, including revocation and local key deletion, in fresh browser contexts.
"""

import argparse
import base64
import ipaddress
import json
import os
import re
from urllib.parse import unquote_to_bytes, urlsplit
from uuid import UUID, uuid4


TITLE = "云上信使"
PHOTO = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
)
UUID_RE = r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
CAPABILITIES = ("dreams", "localCompute", "devices", "privacy")
PROOFS = {
    "enroll": "登记长期设备",
    "approve": "批准新增可信设备",
    "requestRecovery": "申请恢复设备信任",
    "revoke": "撤销设备信任",
    "clear": "清除浏览器中的设备密钥",
}


def uid(value):
    parsed = UUID(value)
    if parsed.int and str(parsed) == value:
        return value
    raise ValueError("Expected a canonical nonzero UUID")


def loopback(url, *, site=False):
    parsed = urlsplit(url)
    host = ipaddress.IPv4Address(parsed.hostname)
    port = parsed.port
    origin = f"https://{host}" + (f":{port}" if port and port != 443 else "")
    path = parsed.path if site else ""
    if (not host.is_loopback or url != origin + path
            or (site and not re.fullmatch(r"/(?:[A-Za-z0-9_-]+/)*", path))):
        raise ValueError("Expected an HTTPS loopback origin or site root")
    return origin


def options(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", required=True, help="HTTPS site root with trailing slash")
    parser.add_argument("--approval-origin", required=True, help="Separate HTTPS identity origin")
    parser.add_argument("--instance", required=True, type=uid)
    parser.add_argument("--dream", required=True, type=uid)
    parser.add_argument("--digest", required=True, help="Pinned published Courier SHA-256")
    for role in ("sender", "reader"):
        parser.add_argument("--" + role, required=True, help="Isolated issuer email at example.test")
        parser.add_argument("--" + role + "-id", required=True, type=uid, help="Hotel traveler UUID")
    parser.add_argument("--test-certificate", action="store_true",
                        help="Allow a self-signed certificate on the two loopback origins")
    args = parser.parse_args(argv)
    try:
        args.origin = loopback(args.base_url, site=True)
        loopback(args.approval_origin)
    except ValueError as error:
        parser.error(str(error))
    if urlsplit(args.origin).hostname == urlsplit(args.approval_origin).hostname:
        parser.error("Use two different loopback hosts for the app and the identity pages")
    if not re.fullmatch(r"[0-9a-f]{64}", args.digest):
        parser.error("Invalid Courier digest")
    for email in (args.sender, args.reader):
        if not re.fullmatch(r"[a-z0-9][a-z0-9._+-]{0,62}@example\.test", email):
            parser.error("Use only synthetic accounts at example.test")
    if args.sender == args.reader or args.sender_id == args.reader_id:
        parser.error("Two distinct synthetic travelers are required")
    return args


def decode64(value):
    return base64.b64decode(value, validate=True)


def check_attachment(body, name):
    assert body[:6] == b"DHCM1\x01"
    main = int.from_bytes(body[6:10], "big")
    thumb = int.from_bytes(body[10:14], "big")
    assert main == len(PHOTO) + 28 and thumb > 28
    assert len(body) == 14 + main + thumb
    assert PHOTO not in body and name.encode() not in body


def check_receipt(delivery, result, room):
    assert set(delivery) <= {
        "id", "groupId", "route", "transportGroup", "epoch", "ciphertextB64", "fileId",
    }
    assert delivery["groupId"] == delivery["transportGroup"] == room
    assert delivery["route"] == "room"
    assert type(delivery["epoch"]) is int and delivery["epoch"] >= 0
    assert type(result["seq"]) is int and result["seq"] > 0
    assert result["stored"] is True
    assert result == {
        "stored": True, "id": uid(delivery["id"]), "seq": result["seq"],
        "epoch": delivery["epoch"], "route": "room", "groupId": room, "transportGroup": room,
    }


class Traffic:
    """Observe the product's own requests. Never mint, replay or alter a business ticket."""

    def __init__(self, context, cfg, samples):
        self.cfg = cfg
        self.origins = {cfg.origin, cfg.approval_origin}
        self.markers = [token for value in samples for token in (value, base64.b64encode(value))]
        self.errors = []
        self.sealed = []
        self.proofs = []
        self.interrupt_send = False
        self.workers = set()
        context.route("**/*", self.route)
        context.on("request", self.observe)
        context.on("page", self.track_page)

    def track_page(self, page):
        page.on("pageerror", lambda _: self.errors.append("uncaught page error"))
        page.on("worker", lambda worker: self.workers.add(worker.url))

    def route(self, route):
        url = urlsplit(route.request.url)
        if f"{url.scheme}://{url.netloc}" in self.origins:
            if (self.interrupt_send and route.request.method == "POST"
                    and route.request.url == self.cfg.base_url + "client/rpc"):
                body = route.request.post_data_json
                if body.get("command") == "sealed" and body["data"]["sealed"]["action"] == "send":
                    self.interrupt_send = False
                    route.abort("connectionreset")
                    return
            route.continue_()
        else:
            self.errors.append("unexpected outbound origin")
            route.abort()

    def private(self, data):
        assert not any(token in data for token in self.markers), "cleartext in transport"

    def observe(self, request):
        try:
            url = urlsplit(request.url)
            if url.scheme in ("data", "blob"):
                return
            assert f"{url.scheme}://{url.netloc}" in self.origins
            self.private(unquote_to_bytes(request.url))
            if request.method != "POST":
                return
            body = request.post_data_buffer or b""
            self.private(body)
            if request.url != self.cfg.base_url + "client/rpc":
                return
            envelope = json.loads(body)
            command = envelope["command"]
            assert command != "local", "browser-local dispatch left the browser"
            if command not in ("sealed", "roomDevice"):
                return
            assert request.headers.get("x-daydream-worker")
            data = envelope["data"]
            assert not ({"dreamCall", "localSession", "localChannel"} & data.keys())
            if command == "roomDevice":
                assert data["ref"] is True
                assert set(data) <= {"op", "nonce", "device", "args", "ref", "requestDigest"}
                assert set(data["args"]) <= {"groupIdB64"}
                assert re.fullmatch(r"[0-9a-f]{64}", data["requestDigest"])
                self.proofs.append(data["op"])
            else:
                assert data["dream"] == self.cfg.dream and data["digest"] == self.cfg.digest
                assert data["source"] == "bridge"
                self.sealed.append((data["sealed"], request))
        except (AssertionError, ValueError, TypeError, KeyError) as error:
            # An event-handler exception must fail the run, without logging payloads.
            self.errors.append("transport check failed (" + type(error).__name__ + ")")

    def calls(self, action, since=0):
        self.check()
        return [(d, r) for d, r in self.sealed[since:] if d["action"] == action]

    def one(self, action, since):
        rows = self.calls(action, since)
        assert len(rows) == 1, f"Expected one {action}, got {len(rows)}"
        data, request = rows[0]
        response = request.response()
        assert response and response.ok, f"No successful {action} response"
        body = response.body()
        self.private(body)
        return data, json.loads(body)["result"]

    def check(self):
        assert not self.errors, self.errors
        assert self.cfg.base_url + "index.html-runtime/browser-worker.js" in self.workers

    def commands(self):
        return {d["command"] for d, _ in self.calls("mls")}


def button(scope, label):
    return scope.get_by_role("button", name=label, exact=True)


def accept_terms(scope, label):
    accept = button(scope, label)
    badge = scope.locator(".legalAcceptedBadge")
    accept.or_(badge).first.wait_for()
    if accept.is_visible():
        scope.get_by_text("阅读隐私规则", exact=True).click()
        accept.click()
    badge.wait_for()


def dialog(page, name):
    role = "alertdialog" if name == "核对本次操作" else "dialog"
    prompt = page.get_by_role(role, name=name, exact=True)
    prompt.wait_for()
    return prompt


def fingerprint(panel):
    value = "".join(panel.locator(".fingerprint").inner_text().split())
    assert re.fullmatch(r"[0-9a-f]{64}", value)
    return value


class Traveler:
    def __init__(self, browser, cfg, role, samples, *, phone=False):
        self.cfg = cfg
        self.email = getattr(cfg, role)
        self.account = getattr(cfg, role + "_id")
        self.context = browser.new_context(
            locale="zh-CN", reduced_motion="reduce", ignore_https_errors=cfg.test_certificate,
            viewport={"width": 414 if phone else 1360, "height": 890},
        )
        self.net = Traffic(self.context, cfg, samples)
        self.context.set_default_timeout(20000)
        self.page = self.context.new_page()
        self.panel = self.page.locator(".devicePanel")
        self.local = self.panel.locator(".deviceEntry").first
        self.window = self.page.locator(f'.capsule[data-dream-window="{cfg.dream}"]')
        self.app = self.page.locator(f'article.programView[aria-label="{TITLE}"]')
        self.surface = self.app.locator("section[data-public-display]")
        self.output = self.surface.locator(":scope > p")

    def login(self):
        cfg, page = self.cfg, self.page
        page.goto(cfg.base_url, wait_until="domcontentloaded")
        with page.expect_response(cfg.base_url + "client/info") as site:
            button(page, "我已知悉，继续").click()
        info = site.value.json()
        assert info["product"] == "traveler" and info["authenticated"] is False
        assert info["architecture"] == "browser" and info["instance"] == cfg.instance
        assert info["publicOrigin"] == cfg.origin and info["publicPath"] == urlsplit(cfg.base_url).path
        assert info["approvalOrigin"] == cfg.approval_origin and info["webIsolation"] == "separate-origin"
        assert info["connection"]["entry"] == cfg.origin
        button(page, "连接设置与邀请").click()
        assert page.get_by_label("酒店服务入口").input_value() == cfg.origin
        button(page, "连接酒店").click()
        page.get_by_text("已核对本次连接，登录成功后绑定账号。").wait_for()
        accept_terms(page, "我同意酒店用户协议")
        with self.context.expect_page() as popup:
            button(page, "内置认证").click()
        identity = popup.value
        auth = re.escape(cfg.approval_origin)
        identity.wait_for_url(re.compile(rf"^{auth}/auth/v1/oidc/authorize(?:\?.*)?$"))
        identity.locator("#email").fill(self.email)
        identity.locator("#password").fill("synthetic-test-only")
        identity.locator("#submit").click()
        identity.wait_for_url(cfg.base_url + "client/confirmation")
        identity.get_by_text("本地模块在此浏览器运行。", exact=False).wait_for()
        identity.get_by_text(cfg.instance, exact=False).wait_for()
        for flag in ("rememberAccount", "retainLocalData", "retainDeviceKeys", "keepLoggedIn", "autoLogin"):
            identity.locator(f'input[name="{flag}"]').check()
        for capability in CAPABILITIES:
            enabled = identity.locator(f'input[name="enable.{capability}"]')
            assert not enabled.is_checked()
            enabled.check()
        with identity.expect_response(cfg.base_url + "client/confirm") as activated:
            button(identity, "确认并进入").click()
        assert activated.value.status == 303
        identity.close()
        button(page, "旅者档案").wait_for()
        self.net.check()
        self.open_devices()

    def open_devices(self):
        self.page.bring_to_front()
        button(self.page, "旅者档案").click()
        button(self.page, "设备与加密").click()
        self.page.locator('.devicePanel[aria-busy="false"] .deviceEntry').first.wait_for()

    def confirm_device(self, action, target=None):
        # The first click is the hotel UI's decision dialog. Only the separate
        # top-level page may actually grant the operation for this visit.
        target = target or self
        with self.context.expect_page() as popup:
            button(dialog(self.page, "核对本次操作"), "确认继续").click()
        approval = popup.value
        origin = re.escape(self.cfg.approval_origin)
        approval.wait_for_url(re.compile(rf"^{origin}/_ddh/manage/{UUID_RE}$"))
        approval.get_by_role("heading", name=PROOFS[action], exact=True).wait_for()
        who = approval.locator("h1 + p + p bdi").all_text_contents()
        assert who[:2] == [self.cfg.instance, self.account], "Unexpected confirmation account"
        assert self.account == target.account
        signer, device, digest = approval.locator("section p bdi").all_text_contents()
        if action == "enroll":
            self.device = uid(device)
            self.fp = fingerprint(self.local)
        assert signer == self.device and device == target.device
        assert digest == target.fp
        button(approval, "本人确认本次操作").click()
        approval.get_by_text("已确认本次操作", exact=True).wait_for()
        approval.close()
        self.page.bring_to_front()
        self.page.locator('.devicePanel[aria-busy="false"]').wait_for()

    def enroll(self, *, pending=False):
        button(self.panel, "登记本机").wait_for()
        # Stop if a pre-existing identity or an unexpected account is present.
        assert self.panel.locator(".fingerprint").count() == int(pending)
        button(self.panel, "登记本机").click()
        self.confirm_device("enroll")
        self.local.get_by_text("本机等待核验" if pending else "本机已受信任", exact=True).wait_for()
        assert fingerprint(self.local) == self.fp
        if not pending:
            assert button(self.local, "撤销设备").is_disabled()
            self.local.get_by_text("最后一台可信设备不能撤销", exact=True).wait_for()

    def approve(self, other):
        assert self.account == other.account and self.device != other.device and self.fp != other.fp
        button(other.panel, "所有可信设备均已丢失").click()
        other.confirm_device("requestRecovery")
        other.panel.get_by_text("供服务器所有者核对的恢复申请", exact=True).wait_for()
        self.page.bring_to_front()
        button(self.panel, "刷新设备").click()
        row = self.panel.locator(".deviceEntry").filter(has_text="待核验")
        approve = button(row, "批准设备")
        approve.wait_for()
        assert approve.is_disabled()
        assert fingerprint(row) == fingerprint(other.local) == other.fp
        row.get_by_label("对照新设备，输入指纹最后 8 位").fill(other.fp[-8:])
        approve.click()
        self.confirm_device("approve", other)
        approve.wait_for(state="detached")
        other.page.bring_to_front()
        button(other.panel, "刷新设备").click()
        other.local.get_by_text("本机已受信任", exact=True).wait_for()

    def enter(self):
        self.page.bring_to_front()
        button(self.page, "梦境大厅").click()
        self.page.get_by_label("在大厅中搜索", exact=True).fill(TITLE)
        self.page.locator(f'button[data-shelf-key$="/{self.cfg.dream}"]:visible').filter(
            has_text=TITLE
        ).first.click()
        launch = f'button[data-dream-open="{self.cfg.dream}"]'
        permissions = self.page.locator(f"section.panel:has(> .row > {launch})")
        accept_terms(permissions, "我同意梦境使用协议")
        permissions.locator(launch).click()
        self.surface.get_by_role("heading", name=TITLE, exact=True).wait_for()
        self.press("核验设备")
        prompt = dialog(self.page, "核验当前设备")
        prompt.get_by_text("本机已受信任", exact=True).wait_for()
        assert fingerprint(prompt.locator(".deviceEntry").first) == self.fp
        button(prompt, "完成").click()
        self.note("操作完成。")

    def press(self, label, value=None):
        self.page.bring_to_front()
        if value is not None:
            self.surface.get_by_role("textbox").fill(value)
        button(self.surface, label).click()

    def note(self, message):
        self.output.filter(has_text=message).wait_for()
        self.net.check()

    def member(self):
        self.press("我的成员编号")
        self.note("我的梦境成员编号")
        member = uid(self.output.inner_text().splitlines()[-1])
        assert member != self.account
        return member

    def permit(self, room=None, *, cancel=False, excluded=None, joining=False, resend=False):
        sending = room is None or resend
        before = len(self.net.sealed)
        self.press("创建或选择投递会话" if sending else "选择收信会话")
        panel = dialog(self.page, "选择加密会话")
        panel.get_by_text("投递来信及管理会话成员" if sending else "阅读来信及图片", exact=True).wait_for()
        picker = panel.get_by_label("选择本次允许的会话")
        grant = button(panel, "授权五分钟")
        assert grant.is_disabled()
        _, rooms = self.net.one("rooms", before)
        if excluded:
            assert all(r["session"] != excluded for r in rooms)
            assert picker.locator(f'option[value="{excluded}"]').count() == 0
        elif room:
            matching = [r for r in rooms if r["session"] == room]
            assert matching == [{
                "session": room, "owner": self.account == self.cfg.sender_id, "joined": not joining,
            }]
        if cancel:
            button(panel, "取消").click()
            self.note("未完成 · CANCELLED")
            assert not self.net.calls("begin", before) and not self.net.calls("confirm", before)
            return
        picker.select_option(room or "create")
        grant.click()
        self.note("已允许投递。" if sending else "已允许读取。")
        begin, challenge = self.net.one("begin", before)
        confirm, accepted = self.net.one("confirm", before)
        if not room:
            _, created = self.net.one("create", before)
            room = uid(created["session"])
        assert begin["session"] == confirm["session"] == room
        assert begin["permission"] == confirm["permission"] == ("e2eeSend" if sending else "e2eeRead")
        assert begin["device"] == confirm["device"] == self.device
        scope = challenge["scope"]
        assert scope["user"] == self.account and scope["device"] == self.device
        assert scope["app"] == self.cfg.dream and scope["package"] == self.cfg.digest
        assert scope["session"] == room and scope["purpose"] == begin["purpose"]
        assert accepted["ticket"] and accepted["expires"] > 0
        assert "permit" in self.net.proofs
        return room

    def membership(self, room, member, action, cancel=False):
        inviting = action == "invite"
        before = len(self.net.sealed)
        self.press("邀请成员" if inviting else "移出成员", member)
        prompt = dialog(self.page, "邀请旅者加入会话" if inviting else "移出会话")
        prompt.get_by_text(member, exact=True).wait_for()
        prompt.get_by_text("会话 " + room, exact=True).wait_for()
        if cancel:
            button(prompt, "取消").click()
            self.note("已取消。")
            assert not self.net.calls(action, before)
        else:
            button(prompt, "确认邀请" if inviting else "确认移出").click()
            self.note("操作完成。")
            data, result = self.net.one(action, before)
            assert data["member"] == member and data["session"] == room
            assert result["invited" if inviting else "removed"] is True

    def interrupt(self, room, text):
        before = len(self.net.sealed)
        self.net.interrupt_send = True
        self.press("发送来信", text)
        self.note("没有收到酒店回执")
        assert not self.net.interrupt_send
        calls = self.net.calls("send", before)
        assert len(calls) == 1 and calls[0][1].response() is None
        data = calls[0][0]
        assert data["session"] == room and data["permission"] == "e2eeSend"
        packet = data["delivery"]
        assert uid(packet["id"]) in self.output.inner_text()
        assert not button(self.surface, "发送来信").count()
        return packet

    def outbox(self, packet):
        proofs = len(self.net.proofs)
        self.press("查看本机待确认")
        self.note("本机共有 1 条待确认")
        assert packet["id"] in self.output.inner_text()
        assert "mlsListPendingDeliveries" in self.net.proofs[proofs:]

    def clear_outbox(self, room, text):
        packet = self.interrupt(room, text)
        self.outbox(packet)
        before, proofs = len(self.net.sealed), len(self.net.proofs)
        self.press("放弃本机重试")
        panel = dialog(self.page, "放弃本机重试")
        panel.get_by_text(packet["id"], exact=False).wait_for()
        button(panel, "取消").click()
        self.note("已取消，保留重试副本。")
        assert "mlsDiscardDelivery" not in self.net.proofs[proofs:]
        self.press("放弃本机重试")
        button(dialog(self.page, "放弃本机重试"), "放弃重试").click()
        self.note("已放弃本机重试。")
        assert "mlsDiscardDelivery" in self.net.proofs[proofs:]
        assert "mlsSettleDelivery" not in self.net.proofs[proofs:]
        assert not self.net.calls("send", before) and not self.net.calls("retract", before)
        self.press("查看本机待确认")
        self.note("这个会话在本机没有待确认的投递。")
        self.surface.get_by_role("textbox").fill("")

    def retry_after_reload(self, room, text):
        packet = self.interrupt(room, text)
        self.page.reload(wait_until="domcontentloaded")
        self.enter()
        assert not button(self.surface, "查看本机待确认").count()
        self.permit(room, resend=True)
        self.outbox(packet)
        before, proofs = len(self.net.sealed), len(self.net.proofs)
        self.press("用原编号重试投递")
        self.note(re.compile(r"^已投递。"))
        data, result = self.net.one("send", before)
        assert data["session"] == room and data["delivery"] == packet
        check_receipt(packet, result, room)
        assert f"回执 {result['seq']} · {result['id']}" in self.output.inner_text()
        ops = self.net.proofs[proofs:]
        assert ops.index("mlsPendingDelivery") < ops.index("mlsSettleDelivery")
        assert "mlsQueueDelivery" not in ops
        return result

    def send(self, room, *, text=None, filename=None):
        self.member()  # Distinguish a fresh receipt from the preceding success message.
        before, proofs = len(self.net.sealed), len(self.net.proofs)
        if filename:
            self.press("选择附件")
            panel = dialog(self.page, "选择本机附件")
            panel.get_by_text("发送范围为当前已核验的 3 台设备。", exact=False).wait_for()
            send = button(panel, "加密并发送")
            assert send.is_disabled()
            panel.get_by_label("选择要加密的附件").set_input_files(
                {"name": filename, "mimeType": "image/png", "buffer": PHOTO}
            )
            send.click()
        else:
            self.press("发送来信", text)
        self.note(re.compile(r"^已投递。"))
        assert self.surface.get_by_role("textbox").input_value() == ""
        data, result = self.net.one("send", before)
        packet = data["delivery"]
        assert data["session"] == room and data["permission"] == "e2eeSend"
        assert data["device"] == self.device and data["roster"]
        check_receipt(packet, result, room)
        assert f"回执 {result['seq']} · {result['id']}" in self.output.inner_text()
        wire = decode64(packet["ciphertextB64"])
        assert wire
        self.net.private(wire)
        ops = self.net.proofs[proofs:]
        assert ops.index("mlsQueueDelivery") < ops.index("mlsSettleDelivery")
        if filename:
            part, _ = self.net.one("filePart", before)
            assert part["id"] == uid(packet["fileId"]) and part["part"] == 0
            check_attachment(decode64(part["data"]), filename)
            begin, _ = self.net.one("fileBegin", before)
            assert begin["name"] == "sealed.bin" and begin["kind"] == "application/ciphertext"
            commit, _ = self.net.one("fileCommit", before)
            assert commit["id"] == part["id"]
        else:
            assert "fileId" not in packet
        return result

    def sync(self, receipts):
        before = len(self.net.sealed)
        self.press("同步来信")
        self.note(f"本页可读取 {len(receipts)} 条来信。")
        request, listing = self.net.one("list", before)
        assert request["permission"] == "e2eeRead" and request["device"] == self.device
        assert len(listing["items"]) == len(receipts)
        for row, receipt in zip(listing["items"], receipts):
            assert row["state"] == "SEALED" and row["message"] == row["id"] == receipt["id"]
            assert row["sequence"] == str(receipt["seq"])
            packet = row["delivery"]
            assert packet["groupId"] == request["session"]
            assert all(packet[key] == receipt[key] for key in ("id", "route", "transportGroup", "epoch", "seq"))

    def read(self, text):
        self.press("阅读来信")
        self.note(text)
        # The local module explicitly selected text for display in this dream.
        assert self.output.inner_text() == text
        assert self.page.locator("dialog.privateView[open]").count() == 0

    def preview(self, filename, *, leave_open=False):
        self.press("查看图片")
        panel = dialog(self.page, "受保护的附件")
        panel.get_by_text(filename, exact=True).wait_for()
        assert filename not in self.app.inner_text()
        assert panel.get_attribute("data-ddh-private") == "true"
        for alt in ("加密基础缩略图", "本机高清预览"):
            image = panel.get_by_role("img", name=alt, exact=True)
            image.wait_for()
            assert image.evaluate("""async image => {
                await image.decode();
                return image.src.startsWith('data:image/') && image.naturalWidth > 0
                    && image.naturalHeight > 0;
            }""")
            if alt == "加密基础缩略图":
                button(panel, "在本机查看大图").click()
        assert panel.evaluate("""panel => panel.scrollWidth <= panel.clientWidth + 1
            && panel.getBoundingClientRect().top >= 0""")
        if not leave_open:
            button(panel, "完成").click()
            self.note("操作完成。")
        return panel

    def close_dream(self):
        self.page.bring_to_front()
        assert self.window.evaluate("node => !node.closest('[aria-hidden=true],[hidden],[inert]')")
        button(self.window, "关闭梦境").click()
        self.app.wait_for(state="detached")

    def revoke(self, other):
        self.close_dream()
        self.open_devices()
        row = self.panel.locator(".deviceEntry").filter(has_text="已信任")
        assert fingerprint(row) == other.fp
        button(row, "撤销设备").click()
        button(dialog(self.page, "核对本次操作"), "取消").click()
        assert fingerprint(row) == other.fp
        button(row, "撤销设备").click()
        self.confirm_device("revoke", other)
        self.local.get_by_text("最后一台可信设备不能撤销", exact=True).wait_for()
        assert button(self.local, "撤销设备").is_disabled()

    def denied(self, since):
        self.press("同步来信")
        self.note(re.compile(r"^未完成 · (ROOM_ACCESS_DENIED|DEVICE_NOT_AUTHORIZED|CONSENT_EXPIRED)$"))
        attempts = self.net.calls("status", since) + self.net.calls("list", since)
        assert any(req.response() and req.response().status == 403 for _, req in attempts)

    def clear_revoked(self):
        self.close_dream()
        self.open_devices()
        button(self.panel, "刷新设备").click()
        button(self.local, "清除本机密钥").click()
        self.confirm_device("clear")
        self.local.get_by_text("登记当前浏览器", exact=True).wait_for()
        assert self.local.locator(".fingerprint").count() == 0


def run(browser, cfg):
    private, later = "letter-" + str(uuid4()), "later-" + str(uuid4())
    filename = "private-" + str(uuid4()) + ".png"
    samples = [private.encode(), later.encode(), filename.encode(), PHOTO]
    sender = Traveler(browser, cfg, "sender", samples)
    reader = Traveler(browser, cfg, "reader", samples)
    phone = Traveler(browser, cfg, "reader", samples, phone=True)
    devices = (sender, reader, phone)
    for peer in devices:
        peer.login()
        peer.enroll(pending=peer is phone)
    assert len({p.device for p in devices}) == len({p.fp for p in devices}) == 3
    reader.approve(phone)
    print("PASS two accounts, three keys, independent confirmations and fingerprint approval")

    for peer in devices:
        peer.enter()
    recipient = reader.member()
    assert recipient == phone.member() and recipient != sender.member()
    room = sender.permit()
    reader.permit(room, cancel=True, excluded=room)
    sender.membership(room, recipient, "invite", cancel=True)
    reader.permit(room, cancel=True, excluded=room)
    sender.membership(room, recipient, "invite")
    reader.permit(room, joining=True)
    phone.permit(room)
    sender.clear_outbox(room, private)
    first = sender.retry_after_reload(room, private)
    print("PASS confirmed local discard, canceled discard, reload, fresh grant and exact retry")
    sender.permit(room)
    for peer in devices:
        peer.sync([first])
        peer.read(private)
    assert {"mlsCreateGroup", "mlsClaimKeyPackage", "mlsSubmitCommit"} <= sender.net.commands()
    added = [member for data, _ in sender.net.calls("mls") if data["command"] == "mlsSubmitCommit"
             for member in data["mls"]["addedDevices"]]
    assert len(added) == 2 and {m["deviceId"] for m in added} == {reader.device, phone.device}
    assert all(m["travelerId"] == reader.account and m["historyMode"] == "after_join" for m in added)
    for peer in (reader, phone):
        assert {"mlsPublishKeyPackages", "mlsFetchWelcomes", "mlsAckWelcome"} <= peer.net.commands()
    print("PASS explicit membership, managed MLS receipt, approved display and sender copy")

    photo = sender.send(room, filename=filename)
    assert photo["seq"] > first["seq"]
    for peer in (reader, phone):
        peer.sync([first, photo])
        peer.preview(filename)
    phone.page.reload(wait_until="domcontentloaded")
    phone.enter()
    assert button(phone.surface, "同步来信").count() == 0
    phone.permit(room)
    phone.sync([first, photo])
    phone.read(private)
    preview = phone.preview(filename, leave_open=True)
    print("PASS encrypted attachment, thumbnail, full image, reload and fresh room permission")

    before = len(phone.net.sealed)
    reader.revoke(phone)
    phone.page.bring_to_front()
    preview.wait_for(state="detached", timeout=15000)
    phone.denied(before)
    phone.clear_revoked()
    reader.enter()
    reader.permit(room)
    before = len(sender.net.sealed)
    after = sender.send(room, text=later)
    assert after["epoch"] > photo["epoch"]
    removed = [device for data, _ in sender.net.calls("mls", before)
               if data["command"] == "mlsSubmitCommit" for device in data["mls"]["removedDevices"]]
    assert removed == [phone.device]
    reader.sync([first, photo, after])
    reader.read(later)
    before = len(reader.net.sealed)
    sender.membership(room, recipient, "remove")
    reader.denied(before)
    for peer in devices:
        peer.net.check()
        assert not peer.net.calls("fileExport")
        peer.context.close()
    print("PASS revocation during preview, local key removal, remaining delivery and member removal")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions are required. Run without -O.")
    configuration = options()
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        chromium = playwright.chromium.launch(channel=os.environ.get("DDH_TEST_BROWSER"), headless=True)
        try:
            run(chromium, configuration)
        finally:
            chromium.close()
