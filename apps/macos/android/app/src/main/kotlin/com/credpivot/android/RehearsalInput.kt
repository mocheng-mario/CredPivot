package com.credpivot.android

import android.content.ContentResolver
import android.net.Uri
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.util.UUID

/** A provider supplies a read-only stream. All bytes go into an already unlinked private inode.
 * Flutter receives an opaque ticket, not the provider URI or a deletable filesystem path.
 */
internal class RehearsalInput {
    val ticket: String = UUID.randomUUID().toString()
    private val streams = RehearsalStreamState<ParcelFileDescriptor>()
    private val signal = CancellationSignal()

    private fun anonymousFile(cache: File): ParcelFileDescriptor {
        val path = File(cache, "$PREFIX${Process.myPid()}-$ticket.empty").absolutePath
        val raw = Os.open(path, OsConstants.O_CREAT or OsConstants.O_EXCL or OsConstants.O_NOFOLLOW or
            OsConstants.O_RDWR or OsConstants.O_CLOEXEC, 384 /* 0600 */)
        try {
            Os.remove(path)
            // A crash before unlink can leave only an empty stub. Never write to any named file.
            check(Os.fstat(raw).st_nlink == 0L)
            return ParcelFileDescriptor.dup(raw)
        } finally { Os.close(raw) }
    }

    fun copyFrom(resolver: ContentResolver, uri: Uri, cache: File, limit: Long) {
        streams.checkCurrent()
        val owner = anonymousFile(cache)
        val sink = try { ParcelFileDescriptor.AutoCloseOutputStream(ParcelFileDescriptor.dup(owner.fileDescriptor)) }
            catch (e: Exception) { owner.close(); throw e }
        try { streams.attach(owner, sink) } catch (e: Exception) { try { sink.close() } finally { owner.close() }; throw e }
        try {
            // Honor asset offsets/length; cancellation also reaches a slow provider during open.
            resolver.openAssetFileDescriptor(uri, "r", signal)?.use { asset ->
                asset.createInputStream().use { input ->
                    try {
                        streams.copy(input, sink, limit)
                    } catch (_: BoundedDocumentInput.TooLarge) {
                        throw AgentFailure("file_size", "文件超过 ${limit / (1024 * 1024)} MiB 限制")
                    }
                }
            } ?: throw AgentFailure("file_read", "无法读取选定的文件")
            streams.finish { Os.lseek(it.fileDescriptor, 0L, OsConstants.SEEK_SET) }
        } finally {
            sink.close()
            streams.writerClosed(sink)
        }
    }

    fun borrow(claim: String): ParcelFileDescriptor {
        if (claim != ticket) throw AgentFailure("locked", "恢复演练已取消")
        return streams.borrow { ParcelFileDescriptor.dup(it.fileDescriptor) }
    }

    // Mark invalid immediately on the UI thread. Never wait there for a provider's close or Binder.
    fun invalidate() = streams.invalidate()

    fun close() = streams.close { signal.cancel() }

    companion object {
        private const val PREFIX = "credpivot-ovb-input-"
        // A stub can exist only before unlink. Never touch a live process's stub, a symlink, or any data.
        fun cleanAbandonedStubs(cache: File) {
            val pattern = Regex("""credpivot-ovb-input-([1-9][0-9]*)-([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\.empty""")
            for (file in cache.listFiles() ?: return) {
                val m = pattern.matchEntire(file.name) ?: continue
                val pid = m.groupValues[1].toIntOrNull() ?: continue
                if (pid == Process.myPid()) continue
                try { Os.kill(pid, 0); continue } catch (e: ErrnoException) { if (e.errno != OsConstants.ESRCH) continue }
                try {
                    val meta = Os.lstat(file.absolutePath)
                    if (OsConstants.S_ISREG(meta.st_mode) && meta.st_uid == Process.myUid() &&
                        meta.st_nlink == 1L && meta.st_size == 0L) Os.remove(file.absolutePath)
                } catch (e: ErrnoException) {
                    if (e.errno != OsConstants.ENOENT) android.util.Log.w("CredPivot", "Rehearsal stub cleanup incomplete")
                }
            }
        }
    }
}
