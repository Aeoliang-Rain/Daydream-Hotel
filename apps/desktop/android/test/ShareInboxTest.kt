package org.daydream.hotel

import java.io.ByteArrayInputStream
import java.io.InputStream
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

private fun ShareInbox.begin(intent: Any, restored: Boolean = false): ShareInbox.Read? {
    val task = receive(intent, restored) ?: return null
    if (bind(task, "uri")) return task
    cancel(task.id)
    return null
}

// Retain the actual destination to observe erasure while read() is blocked.
// Deliberately ignore close and write once more after cancellation.
private class BlockedStream : InputStream() {
    val blocked = CountDownLatch(1)
    val closed = CountDownLatch(1)
    val resume = CountDownLatch(1)
    lateinit var bytes: ByteArray
    override fun read(): Int = error("unexpected single-byte read")
    override fun read(data: ByteArray, off: Int, len: Int): Int {
        if (off == 0) {
            bytes = data
            data[off] = 42
        } else {
            blocked.countDown()
            check(resume.await(320, TimeUnit.SECONDS))
            data[off] = 43
        }
        return 1
    }
    override fun close() = closed.countDown()
}

private fun blockedRead(reason: String, realTime: Boolean = false) {
    var elapsed = 0L
    val clock = { if (realTime) System.nanoTime() / 1_000_000 else elapsed }
    val inbox = ShareInbox(clock)
    val original = Any()
    val old = checkNotNull(inbox.begin(original))
    val stream = BlockedStream()
    val deliveries = AtomicInteger()
    val worker = thread(isDaemon = true) {
        inbox.read(old, { stream }) { deliveries.incrementAndGet() }
    }
    try {
        check(stream.blocked.await(5, TimeUnit.SECONDS))
        check(stream.bytes[0] == 42.toByte())
        check(inbox.begin(Any()) == null)
        when (reason) {
            "offline", "destroy" -> inbox.clear()
            "generation", "cancel" -> inbox.cancel(old.id)
            "expiry" -> {
                if (realTime) Thread.sleep(301_000) else elapsed = 300_000
                inbox.expire()
            }
            else -> error(reason)
        }
        check(stream.bytes.all { it == 0.toByte() })
        check(stream.closed.await(2, TimeUnit.SECONDS))
        check(old.buffer == null && old.stream == null && !inbox.take(old.id, true))
        check(deliveries.get() == 0)
        elapsed = 300_001
        check(inbox.begin(original) == null)
        check(inbox.begin(Any(), restored = true) == null)
        // A new explicit share of the same content gets its own task. The old
        // reader must not remove or deliver it, even when it returns late.
        val fresh = checkNotNull(inbox.begin(Any()))
        check(fresh.id != old.id)
        stream.resume.countDown()
        worker.join(5000)
        check(!worker.isAlive && stream.bytes.all { it == 0.toByte() })
        check(deliveries.get() == 0)
        inbox.read(old, { error("reopened old stream") }) { error("replayed") }
        inbox.read(fresh, { ByteArrayInputStream(byteArrayOf(7)) }) {
            check(it.contentEquals(byteArrayOf(7)) && inbox.take(fresh.id, true))
            check(it[0] == 0.toByte())
            deliveries.incrementAndGet()
        }
        check(!inbox.take(fresh.id, true))
        check(deliveries.get() == 1)
        println("$reason realTime=$realTime cleared before/after unblock, stale=0 fresh=1")
    } finally {
        stream.resume.countDown()
    }
}

// Run with ShareInbox.kt on the JVM. The optional slow run also crosses a real TTL.
fun main(args: Array<String>) {
    for (reason in listOf("offline", "generation", "cancel", "destroy", "expiry")) blockedRead(reason)
    var now = 0L
    val inbox = ShareInbox { now }
    check(ShareInbox { now }.begin(Any(), restored = true) == null)
    val interrupted = Any()
    val pending = checkNotNull(inbox.receive(interrupted, false))
    inbox.clear()
    check(!inbox.bind(pending, "uri") && inbox.begin(interrupted) == null)
    for (outcome in listOf("accepted", "offline", "timeout", "failure", "discard")) {
        val intent = Any()
        val task = checkNotNull(inbox.begin(intent))
        var calls = 0
        var copy: ByteArray? = null
        inbox.read(task, {
            if (outcome == "failure") null else ByteArrayInputStream(byteArrayOf(1))
        }) {
            copy = it
            if (outcome == "timeout") now = task.deadline
            if (outcome == "discard") inbox.cancel(task.id)
            if (inbox.take(task.id, outcome != "offline")) calls++
        }
        check(calls == if (outcome == "accepted") 1 else 0)
        check(copy?.any { it != 0.toByte() } != true && task.buffer == null)
        now = task.deadline + 1
        check(!inbox.take(task.id, true))
        check(inbox.begin(intent) == null)
        inbox.read(task, { error("reopened") }) { error("replayed") }
    }
    println("One-shot handoff, rejection, recreation, discard and expiry passed")
    if ("--real-time" in args) blockedRead("expiry", realTime = true)
}
