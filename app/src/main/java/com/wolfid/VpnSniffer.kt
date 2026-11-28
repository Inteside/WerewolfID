package com.wolfid

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * 免 root 模式：VpnService 抓包。
 *
 * 原理：建立本地 VPN 拦截所有流量，只解析 src port == 6656 的 TCP 明文 protobuf
 * （游戏长连接是裸 TCP 明文，无需解密 HTTPS）。其余包原样转发，不影响正常联网。
 */
class VpnSniffer : VpnService() {

    companion object {
        const val TAG = "WolfVpn"
        const val CHANNEL_ID = "wolf_vpn"
        const val NOTIF_ID = 2
        const val ACTION_STOP = "com.wolfid.STOP_VPN"
        const val PREPARE_OK = 0
        const val GAME_PORT = 6656

        fun prepare(ctx: Context): Intent? = VpnService.prepare(ctx)

        fun start(ctx: Context) {
            ctx.startForegroundService(Intent(ctx, VpnSniffer::class.java))
        }

        fun stop(ctx: Context) {
            ctx.startService(Intent(ctx, VpnSniffer::class.java).setAction(ACTION_STOP))
        }
    }

    private var fd: ParcelFileDescriptor? = null
    private var thread: Thread? = null
    @Volatile private var running = false

    override fun onBind(intent: Intent?): android.os.IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopSelf()
            return START_NOT_STICKY
        }
        startForeground(NOTIF_ID, buildNotif("免root 抓包运行中…"))
        if (!running) startVpn()
        return START_STICKY
    }

    private fun buildNotif(text: String): Notification {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, "抓包", NotificationManager.IMPORTANCE_LOW)
        )
        val stopIntent = PendingIntent.getService(
            this, 0, Intent(this, VpnSniffer::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("狼人杀身份助手")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_menu_compass)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "停止", stopIntent)
            .build()
    }

    private fun startVpn() {
        running = true
        thread = Thread({ vpnLoop() }, "wolf-vpn").apply { start() }
    }

    private fun vpnLoop() {
        try {
            val builder = Builder()
                .setSession("wolfid")
                .addAddress("10.8.0.2", 24)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("223.5.5.5")
                .addDnsServer("8.8.8.8")
                .setMtu(1500)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }
            val pfd = builder.establish() ?: throw IllegalStateException("VPN establish failed")
            fd = pfd

            val input = FileInputStream(pfd.fileDescriptor)
            val output = FileOutputStream(pfd.fileDescriptor)
            val buf = ByteArray(65536)
            val reassembler = TcpReassembler()

            while (running) {
                val n = input.read(buf)
                if (n < 0) break
                // 提取下行（src port == 6656）TCP payload
                extractDownstream(buf, n, GAME_PORT)?.let { payload ->
                    reassembler.feed(payload) { frame ->
                        handleFrame(frame)
                    }
                }
                // 原样转发，保证网络畅通
                output.write(buf, 0, n)
            }
        } catch (e: Exception) {
            Log.e(TAG, "vpn loop", e)
        } finally {
            running = false
            try { fd?.close() } catch (_: Exception) {}
            fd = null
            stopSelf()
        }
    }

    /**
     * 从 IP 包数组里提取「src port == gamePort 且 TCP 有 payload」的 TCP payload。
     * 只返回第一段（单包内通常只有一段有效载荷）。
     */
    private fun extractDownstream(pkt: ByteArray, len: Int, gamePort: Int): ByteArray? {
        if (len < 20) return null
        val b0 = pkt[0].toInt() and 0xff
        val version = b0 ushr 4
        if (version != 4) return null // 只处理 IPv4
        val ihl = (b0 and 0x0f) * 4
        val proto = pkt[9].toInt() and 0xff
        if (proto != 6) return null // 只处理 TCP
        if (len < ihl + 20) return null
        val tcpOff = ihl
        val srcPort = ((pkt[tcpOff].toInt() and 0xff) shl 8) or (pkt[tcpOff + 1].toInt() and 0xff)
        if (srcPort != gamePort) return null // 只关心服务端下发
        val doff = ((pkt[tcpOff + 12].toInt() and 0xff) ushr 4) * 4
        if (len < tcpOff + doff) return null
        val payloadLen = len - tcpOff - doff
        if (payloadLen <= 0) return null
        return pkt.copyOfRange(tcpOff + doff, len)
    }

    private fun handleFrame(frame: ByteArray) {
        val parsed = ProtoParser.parseFrame(frame) ?: return
        Log.d(TAG, ProtoParser.dumpFrame(parsed))
        for (hit in ProtoParser.extractRoles(parsed)) {
            IdentityStore.addRole(hit.userId, hit.roleId, hit.cid)
        }
        extractSeats(parsed)
        extractUserInfo(parsed)
    }

    private fun extractSeats(frame: ProtoParser.Frame) {
        if (frame.cid !in setOf("10101", "10105", "10107", "10108")) return
        frame.body[2]?.forEach { v ->
            if (v is ProtoParser.PbVal.B) {
                val item = ProtoParser.decodePb(v.b)
                val inner = item[1]?.firstOrNull() as? ProtoParser.PbVal.B ?: return@forEach
                val m = ProtoParser.decodePb(inner.b)
                val uid = varintOf(m, 1)
                val seat = varintOf(m, 3)?.toInt()
                if (uid != null && seat != null) IdentityStore.addSeat(seat, uid)
            }
        }
    }

    private fun extractUserInfo(frame: ProtoParser.Frame) {
        if (frame.cid != "35") return
        val uid = varintOf(frame.body, 2)
        val nick = strOf(frame.body, 3)
        val avatar = strOf(frame.body, 4)
        if (uid != null && uid > 0) IdentityStore.addUserInfo(uid, nick ?: "", avatar ?: "")
    }

    private fun varintOf(m: Map<Int, List<ProtoParser.PbVal>>, f: Int): Long? =
        m[f]?.firstNotNullOfOrNull { (it as? ProtoParser.PbVal.V)?.v }

    private fun strOf(m: Map<Int, List<ProtoParser.PbVal>>, f: Int): String? =
        m[f]?.firstNotNullOfOrNull {
            if (it is ProtoParser.PbVal.B) String(it.b, Charsets.UTF_8) else null
        }

    override fun onDestroy() {
        running = false
        thread?.interrupt()
        try { fd?.close() } catch (_: Exception) {}
        fd = null
        super.onDestroy()
    }
}
