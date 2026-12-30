"""Smoke-test the disposable verify.mjs --preview traveler fixture from a fresh browser profile."""

import json
import os
import re
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright


def run(t):
    t.set_default_timeout(25000)
    import time as timing

    start0 = timing.monotonic()
    t.goto("http://127.0.0.1:5173/lab.html", timeout=90000)
    print("initial navigation", round(timing.monotonic() - start0, 2), "s")
    f = t.frame_locator("iframe")
    f.get_by_role("button", name="我已知悉，继续").click()
    f.get_by_text("阅读隐私规则",exact=True).click()
    f.get_by_role("button",name="我同意酒店用户协议",exact=True).click()
    f.get_by_role("button", name="外部认证", exact=True).click()
    f.get_by_text("旅者档案", exact=True).first.wait_for(state="attached")
    for layout in ("phone", "tablet", "desktop"):
        t.locator("#layout").select_option(layout)
        f.locator(".sky[data-layout=" + layout + "]").wait_for()
        assert t.locator("#rotate").is_disabled() == (layout == "phone")
        assert f.locator(".inspectDock").count() == 0
        assert f.locator(".rail").evaluate("n=>n.scrollWidth<=n.clientWidth+1")
        f.locator("nav.rail button").filter(has_text="梦境大厅").first.click()
        f.locator(".dream:visible button:visible").filter(
            has_text="旅途手记"
        ).first.wait_for()
        assert f.get_by_role("heading", name="梦境大厅", exact=True).is_visible()
    f.locator(".dream:visible button:visible").filter(has_text="旅途手记").first.click()
    frame = t.frames[1]
    failures = []
    counts = []
    t.context.on("weberror", lambda e: failures.append(type(e.error).__name__))

    def record(req):
        if req.url.endswith("/client/rpc") and req.method == "POST":
            counts.append(req.post_data_json.get("command"))

    t.context.on("request", record)
    with t.expect_download() as dl:
        f.get_by_role("button", name="创建快捷方式 旅途手记").click()
    info = dl.value.path().read_text("utf8").splitlines()
    assert (
        len(info) == 2
        and info[0] == "[InternetShortcut]"
        and info[1].startswith("URL=")
    )
    link = info[1][4:]
    assert re.fullmatch(
        r"http://127[.]0[.]0[.]1:5173/#open=[a-f0-9-]{36}[.][a-f0-9]{64}", link
    )
    print("shortcut download verified opaque selector without query")

    def check_link(target, hint):
        other = t.context.new_page()
        other.set_default_timeout(15000)
        other.goto(target)
        other.get_by_text(hint, exact=False).first.wait_for()
        assert (
            other.locator(".programView").count() == 0 and not urlsplit(other.url).fragment
        )
        other.close()

    check_link(link, "快捷方式不能代替授权")
    check_link(
        link[:-1] + ("0" if link[-1] != "0" else "1"), "这个快捷方式属于另一个酒店"
    )
    frame.evaluate(
        """()=>{window.stream=[]; document.addEventListener('ddh-environment',e=>stream.push(e.detail))}"""
    )
    f.get_by_role("button", name="授权并打开", exact=True).click()
    f.get_by_role("button", name="继续记录", exact=True).click()
    f.get_by_text("第 1 站", exact=True).wait_for()
    note = f.get_by_label("旅途草稿", exact=True)
    note.fill("有些梦，醒来也要记住。")
    txt = note.input_value()
    note.evaluate(
        """n=>{window.prev=n;n.__instance='same';n.closest('.programView').scrollTop=16}"""
    )

    def status(step):
        t.wait_for_timeout(450)
        snap = frame.evaluate("stream.at(-1)")
        env = snap["effectiveEnvironment"]
        print(
            step,
            env["mode"],
            env["device"],
            env["layout"],
            env["width"],
            env["height"],
            env["input"],
            env["safeArea"],
            env["capsule"],
        )
        assert note.evaluate("n=>n===prev") and note.input_value() == txt
        assert f.get_by_text("第 1 站", exact=True).count() == 1
        assert env["visible"] and env["capsule"]["width"] > 0
        assert env["capsule"]["x"] + env["capsule"]["width"] <= env["width"] + 1
        return env

    assert counts.count("open") == 1
    assert status("first")["mode"] == "split"
    check_link(link, "梦境已在其他窗口打开")
    assert note.input_value() == txt
    f.get_by_role("button", name="打开梦境", exact=True).click()
    assert status("reopen")["mode"] == "split"
    assert counts.count("open") == 1
    print("consent, wrong account, cross-tab and repeat-open OK")
    f.get_by_role("button", name="梦境全屏").click()
    assert status("full")["mode"] == "fullscreen"
    f.get_by_role("button", name="返回分栏").click()
    assert status("back")["mode"] == "split"
    t.locator("#layout").select_option("phone")
    t.locator("#input").select_option("mixed")
    t.locator("#density").select_option("compact")
    t.locator("#content").select_option("tablet")
    t.locator("#insets").select_option("notch")
    phone = status("notched")
    assert (
        phone["mode"] == "fullscreen"
        and phone["device"] == "phone"
        and phone["layout"] == "tablet"
        and phone["density"] == "compact"
        and set(phone["input"]) == {"touch", "pointer", "pen"}
        and phone["safeArea"]["top"] == 36
        and phone["safeArea"]["bottom"] == 20
        and phone["capsule"]["y"] >= 36
    )
    actual = json.loads(t.locator("#actualEnvironment").text_content())
    assert actual == frame.evaluate("stream.at(-1).actualEnvironment")
    assert actual["device"] == "desktop"
    assert actual["platform"] == phone["platform"] == "web"
    assert phone == json.loads(t.locator("#effectiveEnvironment").text_content())
    assert t.locator("#rotate").is_enabled()
    t.locator("#rotate").click()
    assert status("landscape phone dream")["orientation"] == "landscape"
    assert f.get_by_role("button", name="关闭梦境").evaluate(
        """n=>{const r=n.getBoundingClientRect();
        return n.contains(n.ownerDocument.elementFromPoint(r.left+r.width/2,r.top+r.height/2))}"""
    )
    t.locator("#content").select_option("")
    t.locator("#density").select_option("")
    t.locator("#layout").select_option("tablet")
    assert status("tablet")["mode"] == "split"
    t.locator("#rotate").click()
    assert status("portrait")["mode"] == "fullscreen"

    def width_of_host(width):
        field = t.locator("#width")
        field.fill(str(width))
        field.press("Tab")
        t.wait_for_function("width=>document.querySelector('iframe').width === String(width)", arg=width)

    width_of_host(600)
    assert status("600 portrait tablet")["mode"] == "fullscreen"
    f.get_by_role("button", name="返回分栏").click()
    assert status("600 tablet manual split")["mode"] == "split"
    f.get_by_role("button", name="梦境全屏").click()
    assert status("600 tablet full again")["mode"] == "fullscreen"
    t.locator("#mode").select_option("window")
    assert status("simulated")["mode"] == "window"
    assert len(t.context.pages) == 1
    t.locator("#reset").click()
    t.wait_for_function("""() => {
        const real = document.getElementById("actualEnvironment").textContent;
        const shown = document.getElementById("effectiveEnvironment").textContent;
        return real === shown && real.includes('"stage": "debug"');
    }""")
    t.locator("#layout").select_option("desktop")
    t.wait_for_timeout(700)

    def popup():
        with t.context.expect_page(timeout=12000) as event:
            f.get_by_role("button", name="弹出为独立窗口").click()
        child = event.value
        child.set_default_timeout(9000)
        child.get_by_label("旅途草稿", exact=True).wait_for()
        assert not child.evaluate("Boolean(opener)")
        assert child.get_by_label("旅途草稿", exact=True).evaluate(
            "n=>n.__instance==='same'"
        )
        print(
            "detached",
            child.url.split("?")[0],
            child.locator(".programView").evaluate(
                "n=>[n.scrollTop,n.clientWidth,n.clientHeight]"
            ),
        )
        return child

    original_width = int(t.locator("#width").input_value())
    width_of_host(640)
    narrow = status("640 desktop")
    assert narrow["mode"] == "split" and narrow["device"] == "desktop"
    grip = f.get_by_role("slider", name="酒店宽度")
    handle = grip.bounding_box()
    assert handle and handle["width"] > 0
    x = handle["x"] + handle["width"] / 2
    y = handle["y"] + handle["height"] / 2
    t.mouse.move(x, y)
    t.mouse.down()
    t.mouse.move(x - 26, y, steps=5)
    t.mouse.up()
    assert status("640 resize")["width"] > narrow["width"]
    f.get_by_role("button", name="梦境全屏").click()
    assert status("640 full")["mode"] == "fullscreen"
    f.get_by_role("button", name="返回分栏").click()
    assert status("640 split")["mode"] == "split"
    child = popup()
    txt = txt + "二"
    child.get_by_label("旅途草稿", exact=True).fill(txt)
    child.get_by_role("button", name="合并到主窗口").click()
    assert status("merge")["mode"] == "split"
    assert child.is_closed()
    child = popup()
    child.close()
    t.wait_for_timeout(900)
    assert status("native close")["mode"] == "split"
    assert counts.count("open") == 1
    width_of_host(original_width)
    assert status("restore desktop")["mode"] == "split"
    f.get_by_role("button", name="返回", exact=True).first.click()
    f.locator(".dream:visible button:visible").filter(has_text="星空年鉴").first.click()
    f.get_by_role("button", name="授权并打开", exact=True).click()
    f.get_by_text("第 24 夜", exact=False).first.wait_for()
    assert f.get_by_role("tab", name="旅途手记", exact=True).count() == 1
    f.get_by_role("button", name="并排显示", exact=True).click()
    assert note.input_value() == txt
    assert f.locator(".programView:visible").count() == 2
    f.get_by_role("button", name="取消并排").click()
    assert f.locator(".programView:visible").count() == 1
    f.locator(".programView:visible").evaluate("n=>{n.scrollTop=432;n.__same='year'}")
    t.wait_for_timeout(200)
    print(
        "before drag",
        f.locator(".programView:visible").evaluate(
            "n=>[n.scrollTop,n.clientHeight,n.scrollHeight]"
        ),
    )
    tab = f.get_by_role("tab", name="星空年鉴", exact=True)
    loc = tab.bounding_box()
    with t.context.expect_page(timeout=8000) as event:
        x = loc["x"] + loc["width"] / 2
        y = loc["y"] + loc["height"] / 2
        t.mouse.move(x, y)
        t.mouse.down()
        t.mouse.move(x, y + 115, steps=5)
        t.mouse.up()
    child = event.value
    child.set_default_timeout(8000)
    child.locator(".programView").wait_for()
    print(
        "drag attached scroll",
        child.locator(".programView").evaluate("n=>[n.scrollTop,n.__same]"),
    )
    assert child.locator(".programView").evaluate(
        "n=>n.scrollTop===432 && n.__same==='year'"
    )
    child.locator(".programView").evaluate("n=>n.scrollTop=320")
    child.get_by_role("button", name="合并到主窗口").click()
    t.wait_for_timeout(800)
    print(
        "merged scroll",
        f.locator(".programView:visible").evaluate("n=>[n.scrollTop,n.__same]"),
    )
    assert f.locator(".programView:visible").evaluate(
        "n=>n.scrollTop===320 && n.__same==='year'"
    )
    assert counts.count("open") == 2 and "records" not in counts
    print("two independent apps, drag, scroll, merge and original note OK")
    f.get_by_role("button", name="关闭梦境").first.click()
    assert note.input_value() == txt
    f.get_by_role("button", name="关闭梦境").first.click()
    f.get_by_role("button", name="取消", exact=True).click()
    assert note.input_value() == txt
    f.get_by_role("button", name="关闭梦境").first.click()
    f.get_by_role("button", name="放弃更改并关闭", exact=True).click()
    f.locator(".programView").first.wait_for(state="detached")
    extra = t.context.new_page()
    extra.goto(link)
    extra.get_by_label("旅途草稿", exact=True).wait_for()
    assert extra.locator(".programView").count() == 1
    print("direct shortcut after release OK")
    extra.close()
    assert counts.count("open") == 3 and "records" not in counts
    assert not failures, failures
    t.locator("#reset").click()
    f.get_by_role("button", name="旅者档案", exact=True).first.click()
    f.get_by_role("button", name="退出登录").click()
    f.get_by_role("button", name="外部认证", exact=True).wait_for()


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            channel=os.environ.get("DDH_TEST_BROWSER") or None, headless=True
        )
        try:
            run(
                browser.new_context(
                    locale="zh-CN",
                    viewport={"width": 1360, "height": 940},
                    reduced_motion="reduce",
                ).new_page()
            )
        finally:
            browser.close()
    print("Traveler window checks passed")
