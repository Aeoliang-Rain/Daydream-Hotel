"""Run only against a disposable local --preview traveler --test-reader session."""

import base64
import json
import os
import re
from uuid import uuid4
from playwright.sync_api import sync_playwright


def run(b):
    failures = []

    def connect(layout):
        t = b.new_page(
            locale="zh-CN",
            viewport={"width": 1360, "height": 940},
            reduced_motion="reduce",
        )
        t.set_default_timeout(20000)
        t.goto("http://127.0.0.1:5173/lab.html", timeout=90000)
        f = t.frame_locator("iframe")
        t.locator("#layout").select_option(layout)
        f.get_by_role("button", name="我已知悉，继续").click()
        f.get_by_text("阅读隐私规则",exact=True).click()
        f.get_by_role("button",name="我同意酒店用户协议",exact=True).click()
        f.get_by_role("button", name="外部认证", exact=True).click()
        f.get_by_role("button", name="旅者档案", exact=True).first.click()
        btn(f, "设备与加密").click()
        btn(f, "登记本机").wait_for()
        return t, f

    def btn(f, name):
        return f.get_by_role("button", name=name, exact=True)

    def check(f):
        btn(f, "确认继续").click()

    t, a = connect("desktop")
    btn(a, "登记本机").click()
    check(a)
    a.get_by_text("本机已受信任", exact=True).wait_for()
    t.wait_for_timeout(600)
    assert btn(a, "撤销设备").is_disabled()
    assert a.locator(".fingerprint").count() == 1
    print("first confirmed; last device protected")
    t2, b2 = connect("phone")
    btn(b2, "登记本机").click()
    check(b2)
    b2.get_by_text("本机等待核验", exact=True).wait_for()
    btn(b2, "所有可信设备均已丢失").click()
    check(b2)
    b2.get_by_text("供服务器所有者核对的恢复申请", exact=True).wait_for()
    print("signed pending request for review OK")
    fp = b2.locator(".fingerprint").first.inner_text().replace(" ", "")
    assert len(fp) == 64
    btn(a, "刷新设备").click()
    approval = a.locator(".devicePanel button").filter(has_text="批准设备")
    approval.wait_for()
    assert a.locator(".devicePanel button").filter(has_text="批准设备").is_disabled()
    assert a.locator(".fingerprint").last.inner_text().replace(" ", "") == fp
    a.get_by_label("对照新设备，输入指纹最后 8 位").fill(fp[-8:])
    approval.click()
    check(a)
    approval.wait_for(state="detached")
    btn(b2, "刷新设备").click()
    b2.get_by_text("本机已受信任", exact=True).wait_for()
    print("fingerprint match, second browser approved and current")

    def enter(f):
        f.locator("nav.rail button").filter(has_text="梦境大厅").first.click()
        f.locator(".dream:visible button:visible").filter(has_text="书库").first.click()
        f.get_by_role(
            "button", name=re.compile("^(授权并打开|打开梦境)$")
        ).first.click()
        f.locator(".sealedDemo summary").click()

    def output(f, value):
        f.locator(".sealedDemo output").filter(has_text=value).wait_for(timeout=14500)

    def permit(f, access, new=False):
        btn(f, "申请" + access).click()
        picker = f.get_by_label("选择本次允许的会话")
        if new:
            picker.select_option("create")
        else:
            picker.select_option(index=1)
        btn(f, "授权五分钟").click()
        output(f, "授权完成")

    private = "test-sealed-" + str(uuid4())
    sent = []

    photo = base64.b64decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
    )
    name = "private-" + str(uuid4()) + ".png"
    captured = []

    def observe(r):
        if r.method == "POST" and r.post_data_buffer:
            blob = r.post_data_buffer
            if any(
                v in blob
                for v in [
                    private.encode(),
                    name.encode(),
                    photo,
                    base64.b64encode(photo),
                ]
            ):
                sent.append("leak")
            if b'"filePart"' in blob:

                envelope = json.loads(blob)
                if envelope["command"] == "sealed":
                    captured.append(
                        base64.b64decode(envelope["data"]["sealed"]["data"])
                    )

    for page in (t, t2):
        page.on("request", observe)
        page.on("pageerror", lambda msg: failures.append(type(msg).__name__))
    enter(a)
    enter(b2)
    print("both book fixtures running")
    permit(a, "发送", True)
    permit(b2, "展示")
    print("signed consents")
    btn(a, "受保护输入").click()
    a.get_by_label("仅在本机输入").fill(private)
    btn(a, "加密并发送").click()
    output(a, "已发送")
    assert not sent
    print("compose: no cleartext transport")

    def display(f):
        btn(f, "受保护展示").click()
        f.locator("[data-ddh-private=true]").get_by_text(private, exact=True).wait_for()
        assert private not in f.locator(".library").inner_text()

    display(b2)
    btn(b2, "完成").click()
    output(b2, "完成展示")
    btn(b2, "检查展示权限").click()
    output(b2, "ROOM_ACCESS_DENIED")
    print("receiver display no SDK plaintext")
    permit(a, "展示")
    display(a)
    btn(a, "完成").click()
    output(a, "完成展示")
    print("local copy OK")
    btn(a, "发送加密附件").click()
    a.locator("dialog input[type=file]").set_input_files(
        {"name": name, "mimeType": "image/png", "buffer": photo}
    )
    btn(a, "加密并发送").click()
    output(a, "已发送附件")
    assert not sent
    assert len(captured) == 1
    body = captured[0]
    assert body.startswith(b"DHCM1") and body[5] == 1
    assert photo not in body and name.encode() not in body
    assert int.from_bytes(body[6:10], "big") == len(photo) + 28
    assert int.from_bytes(body[10:14], "big") > 28
    print("opaque file, independent thumbnail and no plaintext in traffic")

    def preview(f):
        btn(f, "预览加密附件").click()
        f.locator('dialog img[alt="加密基础缩略图"]').wait_for()
        assert name in f.locator("dialog").inner_text()
        assert name not in f.locator(".library").inner_text()
        btn(f, "在本机查看大图").click()
        f.locator('dialog img[alt="本机高清预览"]').wait_for()
        assert f.locator("dialog").evaluate(
            "n=>n.scrollWidth<=n.clientWidth+1 && n.getBoundingClientRect().top>=0"
        )
        btn(f, "完成").click()
        output(f, "完成预览")

    preview(b2)
    print("protected thumbnail and larger local preview OK")
    t2.reload(timeout=60000)
    t2.locator("#layout").select_option("phone")
    b2.locator("nav.rail").first.wait_for()
    enter(b2)
    permit(b2, "展示")
    preview(b2)
    display(b2)
    print("receiver refresh and reauthorization OK")
    btn(a, "申请读取").click()
    picker = a.get_by_label("选择本次允许的会话")
    picker.select_option(index=1)
    btn(a, "授权五分钟").click()
    output(a, "授权完成")
    btn(a, "检查读取权限").click()
    output(a, "读取成功")
    assert private not in a.locator(".library").inner_text()
    print("approved read returned the message to the authorized caller")
    btn(a, "关闭梦境").click()
    a.locator("nav.rail button").filter(has_text="旅者档案").first.click()
    btn(a, "设备与加密").click()
    btn(a, "撤销设备").last.click()
    btn(a, "取消").click()
    btn(a, "撤销设备").last.click()
    check(a)
    a.get_by_text("最后一台可信设备不能撤销", exact=True).wait_for()
    b2.locator("[data-ddh-private=true]").wait_for(state="detached", timeout=10500)
    assert not sent
    print("revocation closes receiver while displaying, no plaintext in POST")
    t2.bring_to_front()
    t2.wait_for_timeout(650)
    assert b2.locator(".capsule").evaluate(
        "n=>!n.closest('[aria-hidden=true],[hidden],[inert]')"
    )
    btn(b2, "关闭梦境").click()
    b2.locator("nav.rail button").filter(has_text="旅者档案").first.click()
    btn(b2, "设备与加密").click()
    btn(b2, "刷新设备").click()
    btn(b2, "清除本机密钥").wait_for()
    btn(b2, "清除本机密钥").click()
    check(b2)
    b2.get_by_text("登记当前浏览器", exact=True).wait_for()
    print("decline, revoke, reload, local wipe OK")
    assert not failures


if __name__ == "__main__":
    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            channel=os.environ.get("DDH_TEST_BROWSER"), headless=True
        )
        try:
            run(browser)
        finally:
            browser.close()
