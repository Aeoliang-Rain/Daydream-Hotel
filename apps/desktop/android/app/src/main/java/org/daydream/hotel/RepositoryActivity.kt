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

private var repositoryDataDirectorySet = false

internal data class WebScope(
    val scheme: String,
    val host: String,
    val port: Int,
    val prefix: String,
) {
    fun allows(raw: String?): Boolean {
        if (raw == null) return false
        val uri = runCatching { Uri.parse(raw) }.getOrNull() ?: return false
        val urlScheme = uri.scheme?.lowercase() ?: return false
        if (urlScheme != scheme || uri.host?.lowercase() != host || uri.userInfo != null) return false
        if (effectivePort(uri) != port) return false
        val path = uri.encodedPath?.takeIf { it.isNotEmpty() } ?: "/"
        if (!path.startsWith("/") || path.contains('\\')) return false
        if (path.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7f }) return false
        val lower = path.lowercase()
        if (lower.contains("%2f") || lower.contains("%5c") || lower.contains("%2e")) return false
        return prefix.isEmpty() || path == prefix || path.startsWith("$prefix/")
    }

    companion object {
        fun parse(raw: String?): WebScope? {
            if (raw == null) return null
            val uri = runCatching { Uri.parse(raw) }.getOrNull() ?: return null
            val urlScheme = uri.scheme?.lowercase() ?: return null
            if (urlScheme != "http" && urlScheme != "https") return null
            val host = uri.host?.lowercase() ?: return null
            if (host.isEmpty() || uri.userInfo != null || uri.query != null || uri.fragment != null) {
                return null
            }
            val path = uri.encodedPath?.takeIf { it.isNotEmpty() } ?: "/"
            if (!path.startsWith("/") || path.contains("//") || path.contains('\\') ||
                path.contains('%') || path.contains(';')) return null
            if (path.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7f }) return null
            return WebScope(urlScheme, host, effectivePort(uri), path.trimEnd('/'))
        }
    }
}

private fun effectivePort(uri: Uri): Int = when {
    uri.port != -1 -> uri.port
    uri.scheme?.equals("https", ignoreCase = true) == true -> 443
    else -> 80
}

class RepositoryActivity : Activity() {
    companion object {
        const val EXTRA_URL = "org.daydream.hotel.extra.REPOSITORY_URL"
        const val EXTRA_ORIGIN = "org.daydream.hotel.extra.REPOSITORY_ORIGIN"
    }

    private var web: WebView? = null
    private var port = 0
    private var launchUrl = ""
    private var closeButton: Button? = null
    private var cookieReady = false
    private var cancelPending = false
    private var cancelSent = false
    private var closing = false
    private val handler = Handler(Looper.getMainLooper())

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val url = intent?.getStringExtra(EXTRA_URL) ?: run { finish(); return }
        val origin = intent?.getStringExtra(EXTRA_ORIGIN)
        val launchPort = loopbackPort(url)
        if (launchPort == null || origin != "http://127.0.0.1:$launchPort" || !sameLoopback(url, launchPort)) {
            finish()
            return
        }
        port = launchPort
        launchUrl = url
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (!repositoryDataDirectorySet) {
            WebView.setDataDirectorySuffix("git")
            repositoryDataDirectorySet = true
        }
        WebView.setWebContentsDebuggingEnabled(false)
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val close = Button(this).apply {
            text = "关闭"
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
            isSaveEnabled = false
            setOnClickListener { closeWindow() }
        }
        closeButton = close
        root.addView(close)
        val view = WebView(this)
        web = view
        root.addView(view, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        setContentView(root)
        view.settings.apply {
            setJavaScriptEnabled(true)
            setAllowFileAccess(false)
            setAllowContentAccess(false)
            setDomStorageEnabled(true)
            setJavaScriptCanOpenWindowsAutomatically(false)
            setSupportMultipleWindows(false)
            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            setSaveFormData(false)
            setMediaPlaybackRequiresUserGesture(true)
            setGeolocationEnabled(false)
        }
        CookieManager.getInstance().setAcceptThirdPartyCookies(view, false)
        view.setDownloadListener(DownloadListener { _, _, _, _, _ -> })
        view.webChromeClient = WebChromeClient()
        view.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(v: WebView, request: WebResourceRequest): Boolean =
                !sameLoopback(request.url.toString(), port)

            override fun shouldInterceptRequest(
                v: WebView,
                request: WebResourceRequest,
            ): WebResourceResponse? =
                if (sameLoopback(request.url.toString(), port)) null else deniedResource()

            override fun onPageStarted(v: WebView, url: String, favicon: Bitmap?) {
                if (isCallback(url, port)) return
                if (url != launchUrl) cookieReady = true
                if (cancelPending) sendCancel()
            }

            override fun onPageFinished(v: WebView, url: String) {
                if (isCallback(url, port)) {
                    if (closing) finish()
                    return
                }
                if (url != launchUrl) cookieReady = true
                if (cancelPending) sendCancel()
            }
        }
        if (Build.VERSION.SDK_INT >= 33) {
            onBackInvokedDispatcher.registerOnBackInvokedCallback(
                android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT
            ) { closeWindow() }
        }
        view.loadUrl(url)
    }

    private fun closeWindow() {
        if (closing || isFinishing) return
        val view = web
        if (view == null || port == 0) {
            finish()
            return
        }
        closing = true
        closeButton?.isEnabled = false
        handler.removeCallbacksAndMessages(null)
        handler.postDelayed({ if (!isFinishing) finish() }, 2000L)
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
        closeWindow()
    }

    override fun onDestroy() {
        handler.removeCallbacksAndMessages(null)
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

private fun deniedResource() =
    WebResourceResponse("text/plain", "UTF-8", 403, "Forbidden", emptyMap(), null)
