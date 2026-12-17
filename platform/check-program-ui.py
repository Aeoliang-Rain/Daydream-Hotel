"""Run against the disposable --preview traveler --test-program server."""
import os
from pathlib import Path
from playwright.sync_api import sync_playwright


def run(b):
    p = b.new_page(locale="zh-CN", viewport={"width":1360,"height":900}, reduced_motion="reduce")
    p.set_default_timeout(15000)
    errors=[]
    p.on("pageerror",lambda e: errors.append(type(e).__name__))
    p.on("console",lambda c: print("Console",c.type,c.text[:150]) if c.type=="error" and all(s not in c.text.lower() for s in ["token","password","cookie","?","native","@"]) else None)
    def shot(name):
        if os.getenv("DDH_SCREEN_DIR"):
            p.screenshot(path=str(Path(os.environ["DDH_SCREEN_DIR"])/(name+".png")))
    def btn(label):return p.get_by_role("button",name=label,exact=True).first
    try:
        p.goto("http://127.0.0.1:4931/",wait_until="domcontentloaded",timeout=60000)
        btn("我已知悉，继续").click()
        # The non-production issuer listens only on loopback HTTP. Use the real
        # login endpoint directly so the production HTTPS-only UI stays intact.
        p.evaluate("""async()=>{
          const r=await fetch('/client/login?mode=external',{method:'POST',headers:{'X-Daydream':'4','Content-Type':'application/json'},body:'{}'});
          if(!r.ok)throw Error("login");
          const u=new URL((await r.json()).authorize);
          if(u.origin!=='http://127.0.0.1:48542')throw Error("issuer");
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
