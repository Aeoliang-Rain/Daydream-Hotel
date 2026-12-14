package org.daydream.hotel

import java.io.InputStream
import java.util.UUID
import java.util.WeakHashMap

// A replayed Intent and a later explicit share of the same URI are different
// cases. Keep weak identity markers for the former, bounded digests for the latter.
internal class ShareInbox(private val clock: () -> Long) {
    private val consumed = WeakHashMap<Any, Boolean>()
    private val seen = mutableMapOf<String, Long>()
    private val reads = mutableMapOf<String, Read>()

    class Read(val deadline: Long) {
        val id = UUID.randomUUID().toString()
        internal var bound = false
        internal var started = false
        internal var stream: InputStream? = null
        internal var buffer: ByteArray? = null
    }

    @Synchronized
    fun receive(intent: Any, restored: Boolean): Read? {
        if (consumed.put(intent, true) != null || restored) return null
        val now = clock()
        expire()
        seen.entries.removeAll { it.value <= now }
        if (seen.size >= 128 || reads.size >= 8) return null
        return Read(now + 300_000L).also { reads[it.id] = it }
    }

    @Synchronized
    fun bind(task: Read, key: String): Boolean {
        if (!live(task) || task.bound || key in seen || seen.size >= 128) return false
        task.bound = true
        seen[key] = task.deadline
        return true
    }

    @Synchronized
    fun expire() {
        val now = clock()
        reads.values.filter { it.deadline <= now }.forEach { cancel(it.id) }
    }

    @Synchronized
    fun clear() {
        reads.keys.toList().forEach { cancel(it) }
    }

    @Synchronized
    fun cancel(id: String) {
        val task = reads.remove(id) ?: return
        task.buffer?.fill(0)
        task.buffer = null
        // A provider can block in close too. Never wait on it while invalidating
        // a session or holding the native state lock.
        task.stream?.let { stream -> Thread { runCatching { stream.close() } }.start() }
        task.stream = null
    }

    // Native code owns the session lock and has copied the exact bytes. This
    // is the only handoff point. No native call may hold the inbox monitor.
    @Synchronized
    fun take(id: String, online: Boolean): Boolean {
        val task = reads[id] ?: return false
        cancel(id)
        return online && task.started && task.deadline > clock()
    }

    @Synchronized
    private fun live(task: Read) = reads[task.id] === task && task.deadline > clock()

    fun read(task: Read, open: () -> InputStream?, deliver: (ByteArray) -> Unit) {
        synchronized(this) {
            if (task.started || !task.bound || !live(task)) return
            task.started = true
        }
        try {
            val stream = open() ?: return
            val bytes = ByteArray(10 * 1024 * 1024 + 1)
            try {
                val attached = synchronized(this) {
                    live(task).also { valid ->
                        if (valid) {
                            task.stream = stream
                            task.buffer = bytes
                        }
                    }
                }
                if (!attached) {
                    stream.close()
                    return
                }
                var size = 0
                while (size < bytes.size && live(task)) {
                    val count = stream.read(bytes, size, bytes.size - size)
                    if (count < 0) break
                    if (count == 0) return
                    size += count
                }
                val exact = synchronized(this) {
                    if (!live(task) || size !in 1 until bytes.size) return
                    bytes.copyOf(size).also {
                        bytes.fill(0)
                        task.buffer = it
                    }
                }
                try {
                    deliver(exact)
                } finally {
                    exact.fill(0)
                }
            } finally {
                // A non-cooperative provider may write again after cancellation.
                bytes.fill(0)
            }
        } finally {
            cancel(task.id)
        }
    }
}
