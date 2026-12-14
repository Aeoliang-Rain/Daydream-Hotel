package org.daydream.hotel

import android.app.Activity
import android.content.Intent
import android.graphics.Bitmap
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.webkit.CookieManager
import android.webkit.DownloadListener
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.webkit.WebViewDatabase
import android.webkit.WebStorage
import android.widget.Button
import android.widget.LinearLayout

private var authDataDirectorySet = false

class AuthLoginActivity : Activity() {
    companion object {
        const val EXTRA_URL = "org.daydream.hotel.extra.AUTH_URL"
    }

    private var web: WebView? = null
    private var port = 0
    private var launchUrl = ""
    private var cancelButton: Button? = null
    private var callbackSeen = false
    private var cookieReady = false
    private var cancelPending = false
    private var cancelSent = false
    private var cancelling = false
    private var completed = false
    private val timeout = Handler(Looper.getMainLooper())

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val launch = intent?.getStringExtra(EXTRA_URL)
        val launchPort = loopbackPort(launch)
        if (launch == null || launchPort == null) {
            finish()
            return
        }
        port = launchPort
        launchUrl = launch
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (!authDataDirectorySet) {
            WebView.setDataDirectorySuffix("auth")
            authDataDirectorySet = true
        }
        WebView.setWebContentsDebuggingEnabled(false)
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val cancel = Button(this).apply {
            text = "取消"
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
            isSaveEnabled = false
            setOnClickListener { cancelAndFinish() }
        }
        cancelButton = cancel
        root.addView(cancel)
        val view = WebView(this)
        web = view
        root.addView(view, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        setContentView(root)
        view.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        view.settings.apply {
            setJavaScriptEnabled(true)
            setAllowFileAccess(false)
            setAllowContentAccess(false)
            setDomStorageEnabled(true)
            setJavaScriptCanOpenWindowsAutomatically(false)
            setSupportMultipleWindows(false)
            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            setSaveFormData(false)
            setCacheMode(WebSettings.LOAD_NO_CACHE)
            setMediaPlaybackRequiresUserGesture(true)
            setGeolocationEnabled(false)
        }
        CookieManager.getInstance().setAcceptThirdPartyCookies(view, false)
        view.setDownloadListener(DownloadListener { _, _, _, _, _ -> })
        view.webChromeClient = WebChromeClient()
        view.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(v: WebView, request: WebResourceRequest): Boolean {
                val target = request.url.toString()
                if (!sameLoopback(target, port)) return true
                if (isCallback(target, port)) callbackSeen = true
                return false
            }

            override fun shouldInterceptRequest(
                v: WebView,
                request: WebResourceRequest,
            ): WebResourceResponse? =
                if (sameLoopback(request.url.toString(), port)) null else blockedResource()

            override fun onPageStarted(v: WebView, url: String, favicon: Bitmap?) {
                if (isCallback(url, port)) {
                    callbackSeen = true
                    return
                }
                if (url != launchUrl) cookieReady = true
                if (cancelPending && !callbackSeen) sendCancel()
            }

            override fun onPageFinished(v: WebView, url: String) {
                if (isCallback(url, port)) {
                    callbackSeen = true
                    if (!cancelling) completed = true
                    finish()
                    return
                }
                if (url != launchUrl) cookieReady = true
                if (cancelPending && !callbackSeen) sendCancel()
            }
        }
        if (Build.VERSION.SDK_INT >= 33) {
            onBackInvokedDispatcher.registerOnBackInvokedCallback(
                android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT
            ) { cancelAndFinish() }
        }
        timeout.postDelayed({ finish() }, 300_000L)
        view.loadUrl(launch)
    }

    private fun cancelAndFinish() {
        if (completed || cancelling || isFinishing) return
        val view = web
        if (view == null || port == 0) {
            finish()
            return
        }
        cancelling = true
        cancelButton?.isEnabled = false
        timeout.removeCallbacksAndMessages(null)
        timeout.postDelayed({ if (!isFinishing) finish() }, 2000L)
        if (callbackSeen) return
        if (cookieReady) sendCancel() else cancelPending = true
    }

    private fun sendCancel() {
        if (cancelSent) return
        val view = web ?: return
        cancelPending = false
        cancelSent = true
        view.loadUrl("http://127.0.0.1:$port/oauth/callback?error=access_denied")
    }

    @Suppress("DEPRECATION", "OVERRIDE_DEPRECATION")
    override fun onBackPressed() {
        cancelAndFinish()
    }

    override fun onDestroy() {
        timeout.removeCallbacksAndMessages(null)
        val view = web
        web = null
        if (view != null) {
            runCatching {
                view.stopLoading()
                view.clearHistory()
                view.clearCache(true)
                view.clearFormData()
                (view.parent as? android.view.ViewGroup)?.removeView(view)
                view.destroy()
            }
        }
        runCatching {
            val cookies = CookieManager.getInstance()
            cookies.removeAllCookies { runCatching { cookies.flush() } }
            cookies.flush()
            WebStorage.getInstance().deleteAllData()
            val database = WebViewDatabase.getInstance(applicationContext)
            database.clearFormData()
            database.clearHttpAuthUsernamePassword()
        }
        super.onDestroy()
    }
}

private fun plainUrl(raw: String): Boolean =
    !raw.contains('\\') && raw.none { it.isWhitespace() || it.code < 0x20 || it.code == 0x7f }

internal fun loopbackPort(raw: String?): Int? {
    if (raw == null || !raw.startsWith("http://127.0.0.1:") || !plainUrl(raw)) return null
    val uri = runCatching { Uri.parse(raw) }.getOrNull() ?: return null
    val port = uri.port
    if (port < 1024 || port > 65535) return null
    if (uri.scheme != "http" || uri.host != "127.0.0.1" || uri.userInfo != null ||
        uri.fragment != null || uri.encodedAuthority != "127.0.0.1:$port") return null
    val path = uri.encodedPath ?: return null
    if (!path.startsWith("/") || path == "/") return null
    return port
}

internal fun sameLoopback(raw: String?, port: Int): Boolean {
    if (raw == null || !plainUrl(raw)) return false
    val uri = runCatching { Uri.parse(raw) }.getOrNull() ?: return false
    return uri.scheme == "http" && uri.host == "127.0.0.1" && uri.userInfo == null &&
        uri.port == port && uri.encodedAuthority == "127.0.0.1:$port"
}

internal fun isCallback(raw: String?, port: Int): Boolean {
    if (raw == null || !sameLoopback(raw, port)) return false
    return Uri.parse(raw).path == "/oauth/callback"
}

private fun blockedResource() =
    WebResourceResponse("text/plain", "UTF-8", 403, "Forbidden", emptyMap(), null)
