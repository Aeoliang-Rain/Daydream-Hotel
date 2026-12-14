package org.daydream.hotel

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.verify.domain.DomainVerificationManager
import android.content.pm.verify.domain.DomainVerificationUserState
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.security.keystore.*
import android.text.InputType
import android.util.Base64
import android.webkit.*
import android.widget.*
import androidx.webkit.*
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyStore
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import javax.crypto.*
import javax.crypto.spec.GCMParameterSpec

private const val ORIGIN = "https://appassets.androidplatform.net"
private const val DOCUMENT = "$ORIGIN/assets/native.html"
private const val ALIAS = "daydream.envelope.v1"

class MainActivity : Activity() {
    companion object {
        init { System.loadLibrary("daydream_desktop") }
        private val inbox = ShareInbox(SystemClock::elapsedRealtime)
    }
    private external fun start(path: String): Boolean
    private external fun receive(origin: String, main: Boolean, raw: String)
    private external fun generation(): Long
    private external fun beginShare(id: String, generation: Long, mime: String, deadline: Long): Boolean
    private external fun finishShare(id: String, data: ByteArray?)
    private external fun expireShares()
    private external fun callback(url: String)
    private external fun offline()
    private external fun stop()
    private val networkListener = object : ConnectivityManager.NetworkCallback() {
        override fun onLost(network: android.net.Network) = disconnect()
        override fun onCapabilitiesChanged(network: android.net.Network, caps: NetworkCapabilities) {
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) disconnect()
        }
    }
    private lateinit var view: WebView
    private var port: JavaScriptReplyProxy? = null
    @Volatile private var active = false

    private fun disconnect() {
        if (!active) return
        inbox.clear()
        offline()
    }

    override fun onResume() {
        super.onResume()
        if (active) {
            inbox.expire()
            expireShares()
            if (!online()) disconnect()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val version = WebView.getCurrentWebViewPackage()?.versionName?.substringBefore('.')?.toIntOrNull() ?: 0
        if (version < 120 || !WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER) ||
            !start(filesDir.absolutePath)) {
            setContentView(TextView(this).apply { text = "请更新系统 WebView 或检查设备安全存储。" })
            return
        }
        getSystemService(ConnectivityManager::class.java).registerDefaultNetworkCallback(networkListener)
        active = true
        val loader = WebViewAssetLoader.Builder()
            .addPathHandler("/assets/", WebViewAssetLoader.AssetsPathHandler(this)).build()
        view = WebView(this)
        setContentView(view)
        view.settings.apply {
            javaScriptEnabled = true
            allowFileAccess = false
            allowContentAccess = false
            domStorageEnabled = true
            javaScriptCanOpenWindowsAutomatically = false
            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
        }
        view.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(v: WebView, r: WebResourceRequest) = true
            override fun shouldInterceptRequest(v: WebView, r: WebResourceRequest): WebResourceResponse =
                loader.shouldInterceptRequest(r.url) ?: WebResourceResponse("text/plain", "UTF-8", 403, "Forbidden", emptyMap(), null)
        }
        WebViewCompat.addWebMessageListener(view, "daydreamHostBridge", setOf(ORIGIN)) {
            source, message, sourceOrigin, isMainFrame, reply ->
            if (active && source === view && isMainFrame && sourceOrigin.toString() == ORIGIN &&
                view.url == DOCUMENT && message.type == WebMessageCompat.TYPE_STRING) {
                port = reply
                message.data?.let { receive(sourceOrigin.toString(), isMainFrame, it) }
            }
        }
        view.loadUrl(DOCUMENT)
        handle(intent, savedInstanceState != null)
    }

    private fun appLink(): String {
        check(Build.VERSION.SDK_INT >= 31)
        val domain = BuildConfig.APP_LINK_HOST
        val state = getSystemService(DomainVerificationManager::class.java).getDomainVerificationUserState(packageName)
        check(!domain.endsWith(".invalid") && state?.isLinkHandlingAllowed == true &&
            state.hostToStateMap[domain] == DomainVerificationUserState.DOMAIN_STATE_VERIFIED)
        return "https://$domain/oauth/callback"
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (active) handle(intent)
    }
    private fun online(): Boolean {
        val cm = getSystemService(ConnectivityManager::class.java)
        return cm.getNetworkCapabilities(cm.activeNetwork)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
    }
    private fun handle(input: Intent, restored: Boolean = false) {
        if (input.action == Intent.ACTION_VIEW) {
            val url = input.dataString ?: return
            if (runCatching { url.substringBefore('?') == appLink() }.getOrDefault(false)) callback(url)
        }
        if (input.action != Intent.ACTION_SEND) return
        val task = inbox.receive(input,
            restored || input.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0)
        val g = generation()
        setIntent(Intent())
        input.action = null
        input.clipData = null
        val mime = input.type
        input.data = null
        val uri = runCatching { input.getParcelableExtra<Uri>(Intent.EXTRA_STREAM) }.getOrNull()
        input.replaceExtras(null as Bundle?)
        if (task == null) return
        if (uri == null || mime == null || uri.scheme != "content" || uri.authority == packageName) {
            inbox.cancel(task.id)
            return
        }
        val key = Base64.encodeToString(java.security.MessageDigest.getInstance("SHA-256")
            .digest(uri.toString().toByteArray()), Base64.NO_WRAP)
        if (!online()) {
            disconnect()
            return
        }
        if (!inbox.bind(task, key) || !beginShare(task.id, g, mime, task.deadline)) {
            inbox.cancel(task.id)
            return
        }
        Thread {
            var submitted = false
            try {
                inbox.read(task, { contentResolver.openInputStream(uri) }) { data ->
                    finishShare(task.id, data)
                    submitted = true
                }
            } catch (_: Exception) {
                // Untrusted providers may close, fail or revoke permission mid-read.
            } finally {
                if (!submitted) finishShare(task.id, null)
            }
        }.start()
    }

    private val master by lazy {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val secret = (store.getKey(ALIAS, null) as? SecretKey) ?: KeyGenerator.getInstance("AES", "AndroidKeyStore").run {
            init(KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256).build())
            generateKey()
        }
        val info = SecretKeyFactory.getInstance("AES", "AndroidKeyStore").getKeySpec(secret, KeyInfo::class.java) as KeyInfo
        check(secret.encoded == null && info.isInsideSecureHardware && info.keySize == 256)
        secret
    }
    private fun vault(name: String, write: Boolean, value: String?): String {
        val prefs = getSharedPreferences("sealed", MODE_PRIVATE)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val key = master
        if (write) {
            val edit = prefs.edit()
            if (value == null) edit.remove(name) else {
                cipher.init(Cipher.ENCRYPT_MODE, key)
                cipher.updateAAD(name.toByteArray())
                check(cipher.iv.size == 12)
                val sealed = cipher.iv + cipher.doFinal(value.toByteArray())
                edit.putString(name, Base64.encodeToString(sealed, Base64.NO_WRAP))
            }
            check(edit.commit())
            return "ok"
        }
        val sealed = Base64.decode(prefs.getString(name, null) ?: return "", Base64.NO_WRAP)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, sealed, 0, 12))
        cipher.updateAAD(name.toByteArray())
        return String(cipher.doFinal(sealed, 12, sealed.size - 12), Charsets.UTF_8)
    }
    private fun dialog(title: String, edit: Boolean): String {
        val answer = CompletableFuture<String>()
        runOnUiThread {
            val name = EditText(this).apply {
                hint = "请求头名称"
                importantForAutofill = android.view.View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
                isSaveEnabled = false
                inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            }
            val secret = EditText(this).apply {
                hint = "请求头值"
                inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
                importantForAutofill = android.view.View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
                isSaveEnabled = false
            }
            val builder = AlertDialog.Builder(this).setTitle(title)
                .setNegativeButton("取消") { _, _ -> answer.complete("null") }
                .setOnCancelListener { answer.complete("null") }
                .setPositiveButton("确认") { _, _ ->
                    if (edit && name.text.isEmpty() && secret.text.isEmpty()) answer.complete("null")
                    else answer.complete(if (edit) JSONArray(listOf(name.text.toString(), secret.text.toString())).toString() else "ok")
                    secret.text.clear()
                }
            if (edit) builder.setView(LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                addView(name)
                addView(secret)
            }).setNeutralButton("清除") { _, _ -> answer.complete("[\"\",\"\"]") }
            val dialog = builder.create()
            dialog.window?.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
            dialog.setOnDismissListener { name.text.clear(); secret.text.clear() }
            dialog.show()
        }
        return answer.get(180, TimeUnit.SECONDS)
    }

    fun operation(raw: String): String? = runCatching {
        val message = JSONObject(raw)
        val data = message.optJSONArray("data")
        when (message.getString("op")) {
            "elapsed" -> SystemClock.elapsedRealtime().toString()
            "cancelShare" -> {
                inbox.cancel(message.getString("data"))
                "ok"
            }
            "takeShare" -> if (inbox.take(message.getString("data"), active && online())) "ok" else "denied"
            "read" -> vault(message.getString("data"), false, null)
            "write" -> vault(data!!.getString(0), true, if (data.isNull(1)) null else data.getString(1))
            "edit" -> dialog(message.getString("data"), true)
            "confirm" -> dialog(message.getString("data"), false)
            "launch" -> {
                val uri = Uri.parse(message.getString("data"))
                check(uri.scheme == "https")
                val browser = Intent.makeMainSelectorActivity(Intent.ACTION_MAIN, Intent.CATEGORY_APP_BROWSER)
                val target = browser.resolveActivity(packageManager) ?: error("Browser unavailable")
                startActivity(Intent(Intent.ACTION_VIEW, uri).setPackage(target.packageName).addCategory(Intent.CATEGORY_BROWSABLE))
                "ok"
            }
            "appLink" -> appLink()
            "reply" -> {
                val g = data!!.getLong(0)
                val packet = data.getJSONObject(1)
                runOnUiThread {
                    if (active && view.url == DOCUMENT) {
                        if (generation() == g) port?.postMessage(packet.toString())
                        else if (packet.optJSONObject("event")?.optString("kind") == "connection_invalidated")
                            port?.postMessage(JSONObject().put("subscriptionId", packet.getString("subscriptionId"))
                                .put("oldGeneration", packet.getJSONObject("event").getLong("oldGeneration"))
                                .put("error", "CONNECTION_CHANGED").toString())
                        else if (packet.has("id")) port?.postMessage(JSONObject().put("id", packet.getString("id")).put("error", "CONNECTION_CHANGED").toString())
                    }
                }
                "ok"
            }
            else -> error("Unsupported")
        }
    }.getOrNull()

    override fun onDestroy() {
        if (active) {
            active = false
            inbox.clear()
            getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(networkListener)
            port = null
            stop()
            view.destroy()
        }
        super.onDestroy()
    }
}
