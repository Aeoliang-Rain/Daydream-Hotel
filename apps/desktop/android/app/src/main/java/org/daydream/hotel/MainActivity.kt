package org.daydream.hotel

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.Bundle
import android.os.SystemClock
import android.security.keystore.*
import android.util.Base64
import android.webkit.*
import android.widget.*
import androidx.webkit.*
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
        WebViewCompat.addWebMessageListener(view, "daydreamChatFiles", setOf(ORIGIN)) {
            source, message, origin, main, reply ->
            if (active && source === view && main && origin.toString() == ORIGIN &&
                view.url == DOCUMENT && message.type == WebMessageCompat.TYPE_STRING &&
                message.data == "pick") openFiles(reply)
        }
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            onBackInvokedDispatcher.registerOnBackInvokedCallback(
                android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT
            ) { navigateBack() }
        }
        view.loadUrl(DOCUMENT)
        handle(intent, savedInstanceState != null)
    }

    @Suppress("DEPRECATION", "OVERRIDE_DEPRECATION")
    override fun onBackPressed() = navigateBack()

    private fun navigateBack() {
        if (!active || view.url != DOCUMENT) {
            finish()
            return
        }
        // Only the local host may consume Back. Never pass page data or navigate the WebView.
        view.evaluateJavascript(
            "window.dispatchEvent(new Event('daydream-back',{cancelable:true}))"
        ) { unhandled ->
            if (unhandled == "true" && active && view.url == DOCUMENT) moveTaskToBack(true)
        }
    }

    // Only the authenticated top-level host can initiate a picker. No URI is exposed to page code.
    private data class Selection(val reply: JavaScriptReplyProxy, val generation: Long)
    private var selection: Selection? = null

    private fun openFiles(reply: JavaScriptReplyProxy) {
        if (selection != null) return
        selection = Selection(reply, generation())
        try {
            startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "*/*"
                putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
            }, 702)
        } catch (_: Exception) {
            val request = selection ?: return
            finishFiles(request, "error")
        }
    }

    private fun finishFiles(request: Selection, status: String) {
        if (selection !== request) return
        selection = null
        if (active && view.url == DOCUMENT) {
            runCatching { request.reply.postMessage(if (generation() == request.generation) status else "cancel") }
        }
    }

    @Deprecated("Activity result for the platform document provider")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != 702) return
        val request = selection ?: return
        if (resultCode != RESULT_OK || data == null || !active || generation() != request.generation) {
            finishFiles(request, "cancel")
            return
        }
        val clip = data.clipData
        if (clip != null && clip.itemCount !in 1..4) return finishFiles(request, "error")
        val files = if (clip == null) listOfNotNull(data.data)
            else (0 until clip.itemCount).mapNotNull { clip.getItemAt(it).uri }
        Thread {
            val result = runCatching {
                require(files.size in 1..4)
                var left = 10 * 1024 * 1024
                for (uri in files) {
                    require(uri.scheme == "content" && !uri.authority.isNullOrEmpty())
                    val name = contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
                        if (it.moveToFirst()) it.getString(0) else null
                    }?.substringAfterLast('/')?.substringAfterLast('\\')?.take(160) ?: "attachment"
                    val meta = JSONObject().put("name", name).put("mime", contentResolver.getType(uri) ?: "application/octet-stream")
                    val input = requireNotNull(contentResolver.openInputStream(uri))
                    input.use {
                        val buffer = ByteArray(48 * 1024)
                        while (true) {
                            val n = it.read(buffer)
                            if (n < 0) break
                            require(n > 0 && n <= left)
                            left -= n
                            val block = Base64.encodeToString(buffer, 0, n, Base64.NO_WRAP)
                            runOnUiThread {
                                if (active && selection === request && generation() == request.generation && view.url == DOCUMENT)
                                    runCatching { request.reply.postMessage("chunk:" + block) }
                            }
                        }
                    }
                    runOnUiThread {
                        if (active && selection === request && generation() == request.generation && view.url == DOCUMENT)
                            runCatching { request.reply.postMessage(meta.toString()) }
                    }
                }
                "done"
            }.getOrDefault("error")
            runOnUiThread { finishFiles(request, result) }
        }.start()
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

    private val master by lazy { createMaster(ALIAS) }
    private val chatMaster by lazy { createMaster("daydream.chat.storage.v1") }
    private fun createMaster(alias: String): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val secret = (store.getKey(alias, null) as? SecretKey) ?: KeyGenerator.getInstance("AES", "AndroidKeyStore").run {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256).build())
            generateKey()
        }
        val info = SecretKeyFactory.getInstance("AES", "AndroidKeyStore").getKeySpec(secret, KeyInfo::class.java) as KeyInfo
        check(secret.encoded == null && info.isInsideSecureHardware && info.keySize == 256)
        return secret
    }
    private fun vault(name: String, write: Boolean, value: String?): String {
        val prefs = getSharedPreferences("sealed", MODE_PRIVATE)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val key = if (name == "daydream.chat.storage.v1") chatMaster else master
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
    private fun dialog(title: String): String {
        val answer = CompletableFuture<String>()
        runOnUiThread {
            val builder = AlertDialog.Builder(this).setTitle(title)
                .setNegativeButton("取消") { _, _ -> answer.complete("null") }
                .setOnCancelListener { answer.complete("null") }
                .setPositiveButton("确认") { _, _ -> answer.complete("ok") }
            val dialog = builder.create()
            dialog.window?.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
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
            "confirm" -> dialog(message.getString("data"))
            "launch" -> {
                val url = message.getString("data")
                check(loopbackPort(url) != null)
                val intent = Intent(this, AuthLoginActivity::class.java)
                    .putExtra(AuthLoginActivity.EXTRA_URL, url)
                runOnUiThread { runCatching { startActivity(intent) } }
                "ok"
            }
            "repository" -> {
                val payload = message.getJSONObject("data")
                val url = payload.getString("url")
                val origin = payload.getString("origin")
                val port = loopbackPort(url) ?: error("Invalid repository origin")
                check(origin == "http://127.0.0.1:$port" && sameLoopback(url, port))
                val intent = Intent(this, RepositoryActivity::class.java)
                    .putExtra(RepositoryActivity.EXTRA_URL, url)
                    .putExtra(RepositoryActivity.EXTRA_ORIGIN, origin)
                runOnUiThread { runCatching { startActivity(intent) } }
                "ok"
            }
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
        selection = null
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
