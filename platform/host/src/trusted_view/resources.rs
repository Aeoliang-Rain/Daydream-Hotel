//! COM stays on the STA. Workers receive only a bounded request and return
//! bytes. A denial response is installed *before* a request is deferred.
use super::*;
use axum::{
    body::Bytes,
    http::{Method, Request, Response, header},
};
use std::{cell::RefCell, rc::Rc};
use webview2_com::{WebResourceRequestedEventHandler, take_pwstr};
use windows::{
    Win32::UI::Shell::SHCreateMemStream,
    core::{BOOL, PWSTR},
};
use zeroize::Zeroizing;

type Input = Request<Zeroizing<Vec<u8>>>;
type Output = Response<Bytes>;
struct Pending {
    args: ICoreWebView2WebResourceRequestedEventArgs,
    hold: ICoreWebView2Deferral,
    answer: mpsc::Receiver<Option<Output>>,
}
impl Drop for Pending {
    fn drop(&mut self) {
        // SAFETY: the handler always installs a default response and the
        // owning STA releases each deferral exactly once.
        unsafe {
            let _ = self.hold.Complete();
        }
    }
}

pub(super) struct Requests(Rc<RefCell<Vec<Pending>>>);
impl Requests {
    pub(super) fn install(
        view: &View,
        web: &ICoreWebView2,
        env: &ICoreWebView2Environment,
    ) -> Result<Self> {
        let pending = Rc::new(RefCell::new(Vec::new()));
        let queue = pending.clone();
        let scope = view.clone();
        let env = env.clone();
        let sockets = sockets::Connections::default();
        let mut token = 0;
        // SAFETY: invoked on the owning STA, before the first navigation.
        unsafe {
            web.cast::<ICoreWebView2_22>()?
                .AddWebResourceRequestedFilterWithRequestSourceKinds(
                    w!("*"),
                    COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
                    COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS_ALL,
                )?;
            web.add_WebResourceRequested(&WebResourceRequestedEventHandler::create(Box::new(move|_,arg|{
                let Some(args)=arg else {scope.close();return Err(denied());};
                let result=(||{
                    let refusal=env.CreateWebResourceResponse(None,403,w!("Forbidden"),w!("Cache-Control: no-store\r\nContent-Security-Policy: default-src 'none'"))?;
                    args.SetResponse(&refusal)?;
                    if !scope.active() || queue.try_borrow().map_err(|_|denied())?.len()>=48 {return Ok(());}
                    let Ok(req)=read(&scope,&args) else{return Ok(())};
                    let (tx,answer)=mpsc::sync_channel(1);
                    let hold=args.GetDeferral()?;
                    queue.try_borrow_mut().map_err(|_|denied())?.push(Pending{args,hold,answer});
                    let view=scope.clone();
                    let channels=sockets.clone();
                    scope.runtime().spawn(async move {
                        let reply=if view.kind()==Kind::Community && sockets::matches(&req) {
                            channels.dispatch(&view,req).await
                        }else{
                            view.request(req).await
                        };
                        let _=tx.send(reply.ok());
                    });
                    Ok(())
                })();
                if result.is_err(){scope.close();}
                result
            })),&mut token)?;
        }
        Ok(Self(pending))
    }

    pub(super) fn deliver(&self, view: &View, env: &ICoreWebView2Environment) -> Result<()> {
        // Completing an event can reenter WebView2. Never hold a borrow
        // while returning the response to the engine.
        let work = std::mem::take(&mut *self.0.borrow_mut());
        for pending in work {
            match pending.answer.try_recv() {
                Err(mpsc::TryRecvError::Empty) => self.0.borrow_mut().push(pending),
                Ok(Some(reply)) if view.active() => {
                    let res = response(env, reply)?;
                    // SAFETY: the deferral remains live until this scope ends.
                    unsafe {
                        pending.args.SetResponse(&res)?;
                    }
                }
                _ => (),
            }
        }
        Ok(())
    }
}

fn read(view: &View, args: &ICoreWebView2WebResourceRequestedEventArgs) -> Result<Input> {
    // SAFETY: strings are copied and freed using the COM task allocator.
    // No native IStream or event argument leaves this apartment.
    unsafe {
        let mut source = COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS_NONE;
        args.cast::<ICoreWebView2WebResourceRequestedEventArgs2>()?
            .RequestedSourceKind(&mut source)?;
        if source != COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS_DOCUMENT {
            return Err(denied());
        }
        let item = args.Request()?;
        let mut raw = PWSTR::null();
        item.Uri(&mut raw)?;
        let uri = take_pwstr(raw);
        let url = url::Url::parse(&uri).map_err(|_| denied())?;
        if uri != url.as_str() || url.scheme() != "https" || !view.allows(&url) {
            return Err(denied());
        }
        let mut verb = PWSTR::null();
        item.Method(&mut verb)?;
        let method = take_pwstr(verb).parse::<Method>().map_err(|_| denied())?;
        let mut req = Request::builder().method(method.clone()).uri(&uri);
        let fields = item.Headers()?.GetIterator()?;
        let mut more = BOOL::default();
        fields.HasCurrentHeader(&mut more)?;
        let mut total = 0;
        while more.as_bool() {
            let (mut key, mut value) = (PWSTR::null(), PWSTR::null());
            fields.GetCurrentHeader(&mut key, &mut value)?;
            let key = take_pwstr(key);
            let value = take_pwstr(value);
            total += key.len() + value.len();
            if total > 32768 || key.is_empty() {
                return Err(denied());
            }
            req = req.header(key, value);
            fields.MoveNext(&mut more)?;
        }
        let max = match view.kind() {
            Kind::Community => 16 * 1024 * 1024,
            Kind::Login => 1024 * 1024,
            Kind::Privacy => 4096,
        };
        let mut data = Zeroizing::new(Vec::new());
        if !matches!(method, Method::GET | Method::HEAD) {
            if let Ok(stream) = item.Content() {
                let mut buffer = Zeroizing::new([0u8; 16384]);
                loop {
                    let mut n = 0;
                    stream
                        .Read(
                            buffer.as_mut_ptr().cast(),
                            buffer.len() as u32,
                            Some(&mut n),
                        )
                        .ok()?;
                    if n == 0 {
                        break;
                    }
                    if n as usize > buffer.len() || n as usize > max - data.len() {
                        return Err(denied());
                    }
                    data.extend_from_slice(&buffer[..n as usize]);
                }
            }
        }
        let req = req.body(data).map_err(|_| denied())?;
        if req.headers().get_all(header::CONTENT_LENGTH).iter().count() > 1
            || req.headers().get(header::CONTENT_LENGTH).is_some_and(|v| {
                v.to_str().ok().and_then(|s| s.parse::<usize>().ok()) != Some(req.body().len())
            })
        {
            return Err(denied());
        }
        Ok(req)
    }
}

fn response(
    env: &ICoreWebView2Environment,
    reply: Output,
) -> Result<ICoreWebView2WebResourceResponse> {
    let (head, body) = reply.into_parts();
    let mut text = String::new();
    for (key, value) in &head.headers {
        let raw = value.to_str().map_err(|_| denied())?;
        if key == header::SET_COOKIE || raw.contains(['\r', '\n', '\0']) {
            return Err(denied());
        }
        text.push_str(key.as_str());
        text.push_str(": ");
        text.push_str(raw);
        text.push_str("\r\n");
    }
    let status = head.status;
    let reason = HSTRING::from(status.canonical_reason().unwrap_or("Response"));
    // SAFETY: SHCreateMemStream copies this bounded response. No path, file
    // handle or source URL is ever given to the OS as response content.
    unsafe {
        let stream = SHCreateMemStream(Some(&body)).ok_or_else(denied)?;
        env.CreateWebResourceResponse(
            &stream,
            status.as_u16() as i32,
            &reason,
            &HSTRING::from(text),
        )
    }
}
