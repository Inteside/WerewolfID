package com.wolfid

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.IBinder
import android.util.Log
import java.io.BufferedInputStream
import java.io.DataInputStream
import java.io.EOFException
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * root 模式：su 运行 tcpdump 抓 6656 明文，从 stdout 读 pcap 流解析 protobuf。
 *
 * 命令：su -c "tcpdump -i any -s 0 -U -w - 'tcp port 6656'"
 */
class RootSnifferService : Service() {

    companion object {
        const val TAG = "WolfRoot"
        const val CHANNEL_ID = "wolf_sniff"
        const val NOTIF_ID = 1
        const val ACTION_STOP = "com.wolfid.STOP_ROOT"

        fun start(ctx: Context) {
            ctx.startForegroundService(Intent(ctx, RootSnifferService::class.java))
        }

        fun stop(ctx: Context) {
            ctx.startService(Intent(ctx, RootSnifferService::class.java).setAction(ACTION_STOP))
        }
    }

    private var proc: Process? = null
    private var thread: Thread? = null
    @Volatile private var running = false

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopSelf()
            return START_NOT_STICKY
        }
        startForeground(NOTIF_ID, buildNotif("root 抓包运行中…"))
        if (!running) startSniffing()
        return START_STICKY
    }

    private fun buildNotif(text: String): Notification {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, "抓包", NotificationManager.IMPORTANCE_LOW)
        )
        val stopIntent = PendingIntent.getService(
            this, 0, Intent(this, RootSnifferService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("狼人杀身份助手")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_menu_compass)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "停止", stopIntent)
            .build()
    }

    private fun startSniffing() {
        running = true
        thread = Thread({ sniffLoop() }, "wolf-root-sniff").apply { start() }
    }

    private fun sniffLoop() {
        try {
            // 先杀掉旧的 tcpdump，避免端口占用
            runSu("pkill -f 'tcpdump' 2>/dev/null").waitFor()

            val cmd = "su -c \"/system/bin/tcpdump -i any -s 0 -U -w - 'tcp port 6656' 2>/dev/null\""
            proc = Runtime.getRuntime().exec(arrayOf("sh", "-c", cmd))
            val stdout = DataInputStream(BufferedInputStream(proc!!.inputStream))
            val stderr = proc!!.errorStream

            // 读 stderr（su 提示/错误），不阻塞主流程
            Thread({
                val buf = ByteArray(512)
                while (running) {
                    val n = stderr.read(buf)
                    if (n < 0) break
                    Log.w(TAG, "tcpdump stderr: " + String(buf, 0, n))
                }
            }, "wolf-stderr").start()

            val parser = PcapParser()
            val reassembler = TcpReassembler()
            val buf = ByteArray(65536)

            while (running) {
                val n = stdout.read(buf)
                if (n < 0) break
                parser.feed(buf, 0, n) { tcpPayload ->
                    reassembler.feed(tcpPayload) { frameBytes ->
                        handleFrame(frameBytes)
                    }
                }
            }
        } catch (e: EOFException) {
            Log.i(TAG, "stdout closed")
        } catch (e: Exception) {
            Log.e(TAG, "sniff loop", e)
        } finally {
            running = false
            proc?.destroy()
            proc = null
            stopSelf()
        }
    }

    private fun handleFrame(frame: ByteArray) {
        val parsed = ProtoParser.parseFrame(frame) ?: return
        Log.d(TAG, ProtoParser.dumpFrame(parsed))

        // 身份线索
        for (hit in ProtoParser.extractRoles(parsed)) {
            IdentityStore.addRole(hit.userId, hit.roleId, hit.cid)
        }
        // 座位 + 资料
        extractSeats(parsed)
        extractUserInfo(parsed)
    }

    /** 从 cid 10101/10105/10107/10108 提取座位映射。 */
    private fun extractSeats(frame: ProtoParser.Frame) {
        if (frame.cid !in setOf("10101", "10105", "10107", "10108")) return
        val body = frame.body
        // body.field2[] 每项 {1:{1:userId,2:头像,3:座位号}, 2:?, 3:状态}
        body[2]?.forEach { v ->
            if (v is ProtoParser.PbVal.B) {
                val item = ProtoParser.decodePb(v.b)
                val inner = item[1]?.firstOrNull() as? ProtoParser.PbVal.B ?: return@forEach
                val m = ProtoParser.decodePb(inner.b)
                val uid = varintOf(m, 1)
                val seat = varintOf(m, 3)?.toInt()
                if (uid != null && seat != null) {
                    IdentityStore.addSeat(seat, uid)
                }
            }
        }
    }

    /** 从 cid 35 提取玩家资料（userId/昵称/头像）。 */
    private fun extractUserInfo(frame: ProtoParser.Frame) {
        if (frame.cid != "35") return
        val body = frame.body
        val uid = varintOf(body, 2)
        val nick = strOf(body, 3)
        val avatar = strOf(body, 4)
        if (uid != null && uid > 0) {
            IdentityStore.addUserInfo(uid, nick ?: "", avatar ?: "")
        }
    }

    private fun varintOf(m: Map<Int, List<ProtoParser.PbVal>>, f: Int): Long? =
        m[f]?.firstNotNullOfOrNull { (it as? ProtoParser.PbVal.V)?.v }

    private fun strOf(m: Map<Int, List<ProtoParser.PbVal>>, f: Int): String? =
        m[f]?.firstNotNullOfOrNull {
            if (it is ProtoParser.PbVal.B) String(it.b, Charsets.UTF_8) else null
        }

    private fun runSu(cmd: String): Process =
        Runtime.getRuntime().exec(arrayOf("su", "-c", cmd))

    override fun onDestroy() {
        running = false
        proc?.destroy()
        thread?.interrupt()
        super.onDestroy()
    }
}

/** 解析 pcap 流，抽出 TCP payload（双向）。 */
class PcapParser {
    companion object {
        const val LINKTYPE_NULL = 0
        const val LINKTYPE_ETHERNET = 1
        const val LINKTYPE_LINUX_SLL = 113
        const val LINKTYPE_LINUX_SLL2 = 276
    }

    private var buf = ByteArray(0)
    private var globalParsed = false
    private var bigEndian = true
    private var linkType = LINKTYPE_LINUX_SLL
    private var curHeader = ByteArray(16)
    private var curHeaderPos = 0
    private var expectLen = -1
    private var curPkt = ByteArray(0)
    private var curPktPos = 0

    fun feed(data: ByteArray, off: Int, len: Int, onTcp: (ByteArray) -> Unit) {
        buf = buf + data.copyOfRange(off, off + len)
        if (buf.size > 1 shl 20) buf = buf.copyOfRange(buf.size - (1 shl 20), buf.size) // 1MB 上限
        if (!globalParsed && buf.size >= 24) {
            parseGlobal()
        }
        if (!globalParsed) return
        while (true) {
            if (expectLen < 0) {
                if (buf.size - consumed() < 16) return
                // 读包头
                val pos = consumed()
                for (i in 0 until 16) curHeader[i] = buf[pos + i]
                val ts = curHeader[0].toInt()
                val incLen = if (bigEndian)
                    ((curHeader[8].toInt() and 0xff) shl 24) or
                    ((curHeader[9].toInt() and 0xff) shl 16) or
                    ((curHeader[10].toInt() and 0xff) shl 8) or
                    (curHeader[11].toInt() and 0xff)
                else
                    ((curHeader[11].toInt() and 0xff) shl 24) or
                    ((curHeader[10].toInt() and 0xff) shl 16) or
                    ((curHeader[9].toInt() and 0xff) shl 8) or
                    (curHeader[8].toInt() and 0xff)
                if (incLen <= 0 || incLen > 65536) { discardByte(); continue }
                expectLen = incLen
                curPkt = ByteArray(incLen)
                curPktPos = 0
                consume(16)
            } else {
                val pos = consumed()
                val need = expectLen - curPktPos
                val avail = buf.size - pos
                if (avail < need) return
                System.arraycopy(buf, pos, curPkt, curPktPos, need)
                consume(need)
                val payload = extractTcp(curPkt)
                if (payload != null) onTcp(payload)
                expectLen = -1
            }
        }
    }

    private var consumed = 0
    private fun consumed() = consumed
    private fun consume(n: Int) {
        consumed += n
        if (consumed > (1 shl 18)) { // 定期压缩
            buf = buf.copyOfRange(consumed, buf.size)
            consumed = 0
        }
    }
    private fun discardByte() { consume(1) }

    private fun parseGlobal() {
        val magic = ((buf[0].toLong() and 0xffL) shl 24) or
                ((buf[1].toLong() and 0xffL) shl 16) or
                ((buf[2].toLong() and 0xffL) shl 8) or
                (buf[3].toLong() and 0xffL)
        bigEndian = when (magic) {
            0xa1b2c3d4 -> true
            0xd4c3b2a1 -> false
            else -> true
        }
        // network 字段在全局头偏移 20（4字节）
        linkType = if (bigEndian) {
            ((buf[20].toInt() and 0xff) shl 24) or ((buf[21].toInt() and 0xff) shl 16) or
            ((buf[22].toInt() and 0xff) shl 8) or (buf[23].toInt() and 0xff)
        } else {
            ((buf[23].toInt() and 0xff) shl 24) or ((buf[22].toInt() and 0xff) shl 16) or
            ((buf[21].toInt() and 0xff) shl 8) or (buf[20].toInt() and 0xff)
        }
        consume(24)
        globalParsed = true
    }

    private fun extractTcp(pkt: ByteArray): ByteArray? {
        var ipOff = 0
        when (linkType) {
            LINKTYPE_ETHERNET -> ipOff = 14
            LINKTYPE_LINUX_SLL -> ipOff = 16
            LINKTYPE_LINUX_SLL2 -> ipOff = 20
            LINKTYPE_NULL -> ipOff = 4
        }
        if (pkt.size < ipOff + 20) return null
        val b0 = pkt[ipOff].toInt() and 0xff
        val version = b0 ushr 4
        if (version != 4) return null // 只处理 IPv4
        val ihl = (b0 and 0x0f) * 4
        val proto = pkt[ipOff + 9].toInt() and 0xff
        if (proto != 6) return null // 只处理 TCP
        if (pkt.size < ipOff + ihl + 20) return null
        val tcpOff = ipOff + ihl
        val doff = ((pkt[tcpOff + 12].toInt() and 0xff) ushr 4) * 4
        if (pkt.size < tcpOff + doff) return null
        return pkt.copyOfRange(tcpOff + doff, pkt.size)
    }
}

/** TCP 流重组器：累积 payload，切出 [u32 len][protobuf] 帧。 */
class TcpReassembler {
    private var buf = ByteArray(0)

    fun feed(payload: ByteArray, onFrame: (ByteArray) -> Unit) {
        buf = buf + payload
        if (buf.size > 4 shl 20) buf = buf.copyOfRange(buf.size - (4 shl 20), buf.size)
        // 反复尝试切帧
        var progress = true
        while (progress && buf.size >= 4) {
            progress = false
            val len = ((buf[0].toInt() and 0xff) shl 24) or
                    ((buf[1].toInt() and 0xff) shl 16) or
                    ((buf[2].toInt() and 0xff) shl 8) or
                    (buf[3].toInt() and 0xff)
            if (len in 2..65536 && buf.size >= 4 + len) {
                onFrame(buf.copyOfRange(4, 4 + len))
                buf = buf.copyOfRange(4 + len, buf.size)
                progress = true
            } else if (len !in 2..65536) {
                // 非法长度，丢弃 1 字节重同步
                buf = buf.copyOfRange(1, buf.size)
                progress = true
            }
        }
    }
}
