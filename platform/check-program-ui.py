"""Run against the disposable --preview traveler --test-program server."""
import os
from pathlib import Path
from playwright.sync_api import sync_playwright


def run(b):
    video_dir=os.getenv("DDH_VIDEO_DIR")
    p = b.new_page(locale="zh-CN", viewport={"width":1360,"height":900}, reduced_motion="reduce", **({"record_video_dir":video_dir,"record_video_size":{"width":1360,"height":900}} if video_dir else {}))
    calls=[]
    def observe(req):
        if req.url=="http://127.0.0.1:4931/client/rpc" and req.method=="POST":
            data=req.post_data_json
            if data.get("command")=="local" and data["data"].get("method")=="invoke":
                calls.append((req.headers["x-daydream-context"],data["data"]))
    p.on("request",observe)
    def reject(binding, operation):
        from uuid import uuid4
        context,body=binding
        candidate=dict(body,name=operation,request=str(uuid4()))
        status=p.evaluate("""async ([context,candidate])=>{
            const res=await fetch('/client/rpc',{method:'POST',headers:{'X-Daydream':'4','Content-Type':'application/json','X-Daydream-Context':context},body:JSON.stringify({command:'local',data:candidate})});
            return [res.status,(await res.json()).error];
        }""",[context,candidate])
        assert status==[403,"OPERATION_DENIED"],status
        print("Private or superseded channel rejected",operation,status)
    p.set_default_timeout(15000)
    errors=[]
    p.on("pageerror",lambda e: errors.append(type(e).__name__))
    p.on("console",lambda c: print("Console",c.type,c.text[:150]) if c.type=="error" and all(s not in c.text.lower() for s in ["token","password","cookie","?","native","@"]) else None)
    def shot(name):
        if os.getenv("DDH_SCREEN_DIR"):
            p.screenshot(path=str(Path(os.environ["DDH_SCREEN_DIR"])/(name+".png")))
    def btn(label):return p.get_by_role("button",name=label,exact=True).first
    try:
        p.add_init_script("""{
          const Original = window.Audio;
          const tracks = [];
          window.Audio = class extends Original {constructor(src){super(src);tracks.push(this)}};
          window.trackStatus=()=>tracks.map(a=>({paused:a.paused,cursor:a.currentTime}));
        }""")
        p.goto("http://127.0.0.1:4931/",wait_until="domcontentloaded",timeout=60000)
        btn("我已知悉，继续").click()
        # The non-production issuer listens only on loopback HTTP. Use the real
        # login endpoint directly so the production HTTPS-only UI stays intact.
        p.evaluate("""async()=>{
          const {legal:s}=await(await fetch('/client/info')).json();
           const legal={issue:s.digest,informed:s.privacyDigest,accepted:s.agreementDigest};
           const r=await fetch('/client/login?mode=external',{method:'POST',headers:{'X-Daydream':'4','Content-Type':'application/json'},body:JSON.stringify({legal})});
          if(!r.ok)throw Error("login");
          const u=new URL((await r.json()).authorize);
          if(u.origin!=='https://identity.example.test'||!/^[/]_ddh[/]start[/][A-Za-z0-9_-]{43}$/.test(u.pathname)||u.search||u.hash)throw Error("issuer");
              u.href="http://127.0.0.1:48542"+u.pathname;
          location.href=u.href;
        }""")
        btn("梦境大厅").click()
        p.locator(".dream:visible button:visible").filter(has_text="旅者说明书").first.click()
        btn("授权并打开").click()
        p.get_by_text("选择想了解的章节",exact=True).wait_for()
        shot("project05-contents")
        for label, text in [("入住之后", "在梦境大厅按类型查找梦境。"), ("出发之前", "在我的美梦里整理收藏。")]:
            btn(label).click()
            p.get_by_text(text, exact=True).wait_for()
            shot("project05-" + label)
            btn("回到目录").click()
        print("Installed production Web assets: independently compiled chapter navigation OK")
        tests=p.evaluate("""async()=>{
         async function probe(body){
          const w=new Worker('/device/program.worker.js',{type:'module'});
          const result=await new Promise((ok,fail)=>{
           const timer=setTimeout(()=>fail(Error('outside deadline')),5500);
           w.onerror=()=>fail(Error('worker failed'));
           w.onmessage=({data})=>{
             if(data.error||data.id===2){clearTimeout(timer);ok(data);return}
             w.postMessage({id:2,method:'view',args:[]});
           };
           w.postMessage({id:1,method:'init',args:[body]});
          });w.terminate();return result;
         }
         return [await probe('var Dream={view:()=>[typeof window,typeof document,typeof fetch,typeof postMessage,typeof localStorage,typeof navigator,typeof WebSocket,typeof process,typeof require,typeof XMLHttpRequest]}'),
          await probe('var Dream={view:()=>{while(true){}}}'),
          await probe('var Dream={view:()=>"x".repeat(100000)}')];
        }""")
        print("Isolation controls",tests)
        assert tests[0]["result"]==["undefined"]*10
        assert tests[1]["error"]=="EXECUTION_TIMEOUT"
        assert tests[2]["error"]=="RESULT_LIMIT"
        btn("关闭梦境").click()
        btn("返回").click()
        p.locator(".dream:visible button:visible").filter(has_text="云海随身听").first.click()
        btn("授权并打开").click()
        p.get_by_text("已暂停 · 共播放 0 次",exact=True).wait_for()
        import io, wave, math, struct
        sound=io.BytesIO()
        with wave.open(sound,"wb") as f:
            f.setparams((1,2,8000,0,"NONE",""))
            f.writeframes(b"".join(struct.pack("<h",int(400*math.sin(n*0.23))) for n in range(8000*45)))
        p.locator("input[type=file][accept='audio/*']").set_input_files({"name":"tone.wav","mimeType":"audio/wav","buffer":sound.getvalue()})
        btn("播放").click()
        p.get_by_text("正在播放 · 共播放 1 次",exact=True).wait_for()
        for _ in range(50):
            if p.evaluate("trackStatus()[0]?.cursor>0.2"):
                break
            p.wait_for_timeout(100)
        else:
            raise AssertionError("audio timeline did not advance")
        first=p.evaluate("trackStatus()")
        shot("radio-regular")
        first_binding=calls[-1]
        reject(first_binding,"music.export")
        box=p.get_by_role("combobox",name="界面",exact=True)
        box.select_option("large")
        p.get_by_text("播放次数 1",exact=True).wait_for()
        p.get_by_role("heading",name="正在播放",exact=True).wait_for()
        second_binding=calls[-1]
        assert second_binding[1]["channel"]!=first_binding[1]["channel"]
        assert second_binding[1]["session"]==first_binding[1]["session"]
        reject(first_binding,"music.pause")
        shot("radio-large")
        box.select_option("regular")
        p.get_by_text("正在播放 · 共播放 1 次",exact=True).wait_for()
        third_binding=calls[-1]
        assert len({x[1]["channel"] for x in [first_binding,second_binding,third_binding]})==3
        assert third_binding[1]["session"]==first_binding[1]["session"]
        import hashlib
        print("Session fingerprint",hashlib.sha256(first_binding[1]["session"].encode()).hexdigest()[:16])
        reject(second_binding,"music.pause")
        second=p.evaluate("trackStatus()")
        assert len(first)==len(second)==1
        assert not second[0]["paused"] and second[0]["cursor"]>first[0]["cursor"]
        btn("暂停").click()
        p.get_by_text("已暂停 · 共播放 1 次",exact=True).wait_for()
        assert p.evaluate("trackStatus()")[0]["paused"]
        print("One track, two independent frontend modules and one Rust session",first,second)
        btn("返回").click()
        p.locator(".dream:visible button:visible").filter(has_text="旅者说明书").first.click()
        btn("打开梦境").click()
        btn("入住之后").click()
        btn("并排显示").click()
        p.get_by_text("在梦境大厅按类型查找梦境。",exact=True).wait_for()
        p.get_by_text("已暂停 · 共播放 1 次",exact=True).wait_for()
        assert p.locator(".dreamSlot:visible").count()==2
        shot("two-surfaces")
        btn("取消并排").click()
        btn("梦境全屏").click()
        p.locator('.dreamSlot[data-mode="fullscreen"]:visible').wait_for()
        p.set_viewport_size({"width":660,"height":244})
        p.get_by_text("当前内容已保留。",exact=False).wait_for()
        assert btn("回到目录").is_disabled()
        p.set_viewport_size({"width":1360,"height":900})
        btn("返回分栏").click()
        p.locator('.dreamSlot[data-mode="split"]:visible').wait_for()
        p.get_by_text("在梦境大厅按类型查找梦境。",exact=True).wait_for()
        with p.expect_popup() as pop:
            btn("弹出为独立窗口").click()
        win=pop.value
        win.get_by_text("在梦境大厅按类型查找梦境。",exact=True).wait_for()
        win.get_by_role("button",name="合并到主窗口",exact=True).click()
        p.get_by_text("在梦境大厅按类型查找梦境。",exact=True).wait_for()
        btn("关闭梦境").click()
        p.get_by_text("已暂停 · 共播放 1 次",exact=True).wait_for()
        btn("播放").click()
        p.get_by_text("正在播放 · 共播放 2 次",exact=True).wait_for()
        assert calls[-1][1]["session"]==first_binding[1]["session"]
        assert len(p.evaluate("trackStatus()"))==1
        btn("暂停").click()
        p.get_by_text("已暂停 · 共播放 2 次",exact=True).wait_for()
        print("Parallel apps, live resize refusal and recovery, popup rejoin, original session OK")
        btn("关闭梦境").click()
        btn("返回").click()
        p.locator(".dream:visible button:visible").filter(has_text="晨光积分").first.click()
        btn("授权并打开").click()
        btn("允许此云函数").wait_for()
        btn("领取今日积分").click()
        p.get_by_text("请先在上方允许此云函数。",exact=True).wait_for()
        btn("允许此云函数").click()
        btn("撤销云函数授权").wait_for()
        # A different browser profile signs into the same traveler through the issuer.
        # Hold the first call until both verified frontend instances have submitted.
        q=b.new_page(locale="zh-CN",viewport={"width":1032,"height":764},reduced_motion="reduce")
        q.set_default_timeout(15000)
        def second_btn(label):return q.get_by_role("button",name=label,exact=True).first
        try:
            q.goto("http://127.0.0.1:4931/",wait_until="domcontentloaded",timeout=60000)
            second_btn("我已知悉，继续").click()
            # The non-production issuer listens only on loopback HTTP. Use the real
            # login endpoint directly so the production HTTPS-only UI stays intact.
            q.evaluate("""async()=>{
              const {legal:s}=await(await fetch('/client/info')).json();
           const legal={issue:s.digest,informed:s.privacyDigest,accepted:s.agreementDigest};
           const r=await fetch('/client/login?mode=external',{method:'POST',headers:{'X-Daydream':'4','Content-Type':'application/json'},body:JSON.stringify({legal})});
              if(!r.ok)throw Error("login");
              const u=new URL((await r.json()).authorize);
              if(u.origin!=='https://identity.example.test'||!/^[/]_ddh[/]start[/][A-Za-z0-9_-]{43}$/.test(u.pathname)||u.search||u.hash)throw Error("issuer");
              u.href="http://127.0.0.1:48542"+u.pathname;
              location.href=u.href;
            }""")
            second_btn("梦境大厅").click()
            q.locator(".dream:visible button:visible").filter(has_text="晨光积分").first.click()
            second_btn("打开梦境").click()
            second_btn("撤销云函数授权").wait_for()
            assert p.context.cookies()!=q.context.cookies()
            requests=[]
            def join(route):
                if route.request.post_data_json.get("command")!="callFunction":
                    return route.continue_()
                requests.append(route)
                if len(requests)==2:
                    for req in requests:req.continue_()
                if len(requests)>2:route.continue_()
            for page in (p,q):page.route("**/client/rpc",join)
            btn("领取今日积分").click()
            second_btn("领取今日积分").click()
            for page in (p,q):
                page.get_by_text("当前余额 10 积分。",exact=False).wait_for()
                page.unroute("**/client/rpc",join)
            assert len(requests)==2
            assert sum(page.get_by_text("今天收到 10 积分。").count() for page in (p,q))==1
            assert sum(page.get_by_text("今天已领取。").count() for page in (p,q))==1
            shot("points-credit")
            if os.getenv("DDH_SCREEN_DIR"):
                q.screenshot(path=str(Path(os.environ["DDH_SCREEN_DIR"])/"points-second.png"))
            print("Two independent browser sessions, two calls released together, one award, balances 10/10")
        finally:q.close()
        btn("领取今日积分").click()
        p.get_by_text("今天已领取。",exact=False).wait_for()
        p.get_by_text("当前余额 10 积分。",exact=False).wait_for()
        btn("撤销云函数授权").click()
        btn("允许此云函数").wait_for()
        btn("领取今日积分").click()
        p.get_by_text("请先在上方允许此云函数。",exact=True).wait_for()
        print("Cloud execution requires separate approval, daily credit once, revoke OK")
        btn("关闭梦境").click()
        btn("旅者档案").click()
        status=p.get_by_role("region",name="本次登录的自动允许")
        status.get_by_text("已关闭",exact=True).wait_for()
        assert status.get_by_text("仅本机客户端",exact=True).count()==2
        assert status.get_by_role("button",name="全部关闭").is_disabled()
        assert status.locator(".visitOption").count()==3
        assert status.get_by_role("button").count()==2
        assert status.get_by_role("switch").count()==0
        shot("visit-status")
        print("Three individual statuses, no grant controls, Web local features unavailable")
        assert not errors,errors
        print("No ambient browser or server APIs, runaway CPU stopped, oversized result rejected")
    except Exception:
        shot("project05-error")
        raise
    finally:p.close()


if __name__=="__main__":
    with sync_playwright() as pw:
        browser=pw.chromium.launch(channel=os.environ.get("DDH_TEST_BROWSER"),headless=True)
        try:run(browser)
        finally:browser.close()
