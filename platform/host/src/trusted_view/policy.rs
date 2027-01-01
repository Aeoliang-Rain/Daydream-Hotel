//! The login, confirmation and community windows never share a browser
//! context or a page-to-host API with the application UI.
use super::*;
use webview2_com::{
    BasicAuthenticationRequestedEventHandler, ClientCertificateRequestedEventHandler,
    DownloadStartingEventHandler, LaunchingExternalUriSchemeEventHandler,
    NavigationStartingEventHandler, NewWindowRequestedEventHandler,
    PermissionRequestedEventHandler, ProcessFailedEventHandler,
    ServerCertificateErrorDetectedEventHandler, WindowCloseRequestedEventHandler, take_pwstr,
};
use windows::core::PWSTR;

pub(super) fn install(
    view: &View,
    web: &ICoreWebView2,
    controller: &ICoreWebView2Controller,
) -> Result<()> {
    let community = view.kind() == Kind::Community;
    let mut token = 0;
    // SAFETY: all handlers run in this controller's single-threaded apartment.
    // Every option is set before navigation and failure aborts the window.
    unsafe {
        let settings = web.Settings()?.cast::<ICoreWebView2Settings6>()?;
        settings.SetIsWebMessageEnabled(false)?;
        settings.SetAreHostObjectsAllowed(false)?;
        settings.SetAreDevToolsEnabled(false)?;
        settings.SetAreDefaultContextMenusEnabled(false)?;
        settings.SetIsStatusBarEnabled(false)?;
        settings.SetAreDefaultScriptDialogsEnabled(community)?;
        settings.SetAreBrowserAcceleratorKeysEnabled(false)?;
        settings.SetIsBuiltInErrorPageEnabled(false)?;
        settings.SetIsPasswordAutosaveEnabled(false)?;
        settings.SetIsGeneralAutofillEnabled(false)?;
        settings.SetIsSwipeNavigationEnabled(false)?;
        settings.SetIsScriptEnabled(view.kind() != Kind::Privacy)?;
        controller
            .cast::<ICoreWebView2Controller4>()?
            .SetAllowExternalDrop(false)?;
        let scope = view.clone();
        web.add_NavigationStarting(
            &NavigationStartingEventHandler::create(Box::new(move |_, args| {
                let a = args.ok_or_else(denied)?;
                a.SetCancel(true)?;
                let mut text = PWSTR::null();
                a.Uri(&mut text)?;
                let raw = take_pwstr(text);
                let Ok(target) = url::Url::parse(&raw) else {
                    return Ok(());
                };
                if !scope.allows(&target) || target.as_str() != raw {
                    return Ok(());
                }
                // The loopback URI is an OAuth redirect identifier. Do not
                // navigate to it or put its query on the local socket.
                if target.scheme() == "http" {
                    let view = scope.clone();
                    let req = axum::http::Request::get(raw)
                        .body(zeroize::Zeroizing::new(Vec::new()))
                        .map_err(|_| denied())?;
                    scope.runtime().spawn(async move {
                        if view.request(req).await.is_err() {
                            view.close();
                        }
                    });
                    return Ok(());
                }
                a.SetCancel(false)
            })),
            &mut token,
        )?;
        web.add_FrameNavigationStarting(
            &NavigationStartingEventHandler::create(Box::new(|_, args| {
                args.ok_or_else(denied)?.SetCancel(true)
            })),
            &mut token,
        )?;
        web.add_NewWindowRequested(
            &NewWindowRequestedEventHandler::create(Box::new(|_, args| {
                args.ok_or_else(denied)?.SetHandled(true)
            })),
            &mut token,
        )?;
        web.add_PermissionRequested(
            &PermissionRequestedEventHandler::create(Box::new(|_, args| {
                args.ok_or_else(denied)?
                    .SetState(COREWEBVIEW2_PERMISSION_STATE_DENY)
            })),
            &mut token,
        )?;
        let scope = view.clone();
        web.add_ProcessFailed(
            &ProcessFailedEventHandler::create(Box::new(move |_, _| {
                scope.close();
                Ok(())
            })),
            &mut token,
        )?;
        let scope = view.clone();
        web.add_WindowCloseRequested(
            &WindowCloseRequestedEventHandler::create(Box::new(move |_, _| {
                scope.close();
                Ok(())
            })),
            &mut token,
        )?;
        let api = web.cast::<ICoreWebView2_18>()?;
        api.add_LaunchingExternalUriScheme(
            &LaunchingExternalUriSchemeEventHandler::create(Box::new(|_, args| {
                args.ok_or_else(denied)?.SetCancel(true)
            })),
            &mut token,
        )?;
        api.add_ClientCertificateRequested(
            &ClientCertificateRequestedEventHandler::create(Box::new(|_, args| {
                let a = args.ok_or_else(denied)?;
                a.SetCancel(true)?;
                a.SetHandled(true)
            })),
            &mut token,
        )?;
        api.add_BasicAuthenticationRequested(
            &BasicAuthenticationRequestedEventHandler::create(Box::new(|_, args| {
                args.ok_or_else(denied)?.SetCancel(true)
            })),
            &mut token,
        )?;
        api.add_ServerCertificateErrorDetected(
            &ServerCertificateErrorDetectedEventHandler::create(Box::new(|_, args| {
                args.ok_or_else(denied)?
                    .SetAction(COREWEBVIEW2_SERVER_CERTIFICATE_ERROR_ACTION_CANCEL)
            })),
            &mut token,
        )?;
        let scope = view.clone();
        api.add_DownloadStarting(
            &DownloadStartingEventHandler::create(Box::new(move |_, args| {
                let a = args.ok_or_else(denied)?;
                a.SetCancel(true)?;
                if community {
                    let mut raw = PWSTR::null();
                    a.DownloadOperation()?.Uri(&mut raw)?;
                    if url::Url::parse(&take_pwstr(raw)).is_ok_and(|u| scope.allows(&u)) {
                        // Keep the engine's download UI and security checks.
                        a.SetCancel(false)?;
                    }
                }
                Ok(())
            })),
            &mut token,
        )?;
    }
    Ok(())
}
