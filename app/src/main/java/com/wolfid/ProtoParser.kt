package com.wolfid

import kotlin.math.min

/**
 * 狼人杀 6656 长连接 protobuf 协议解析器。
 *
 * 帧格式：[u32 大端长度][protobuf]
 * 外层：field1 = header（含 type/timestamp/cid），field2 = body（业务数据）
 * header 结构：field1=type(varint), field5=服务器时间戳ms(varint), field7=cid(str)
 *
 * 身份泄露点：
 *   cid 10203 body.field6 = {1:userId, 2:roleId}
 *   cid 10239 body.field4 = {1:userId, 2:roleId}
 *   cid 10245 body.field2[] = {1:roleId, 2:角色名, 3:人数}  (板子配置)
 */
object ProtoParser {

    /** 解析出的单条身份线索。 */
    data class RoleHit(
        val userId: Long,
        val roleId: Int,
        val cid: String,
        val ts: Long = System.currentTimeMillis()
    )

    /** 解析出的帧摘要。 */
    data class Frame(
        val cid: String,
        val type: Long,
        val body: Map<Int, List<PbVal>>,
        val raw: ByteArray
    )

    /** protobuf wire 值。 */
    sealed class PbVal {
        data class V(val v: Long) : PbVal()
        data class B(val b: ByteArray) : PbVal()
    }

    // ---------- 帧切分 ----------

    /**
     * 从 TCP 字节流里提取所有 [u32 len][protobuf] 帧。
     * 带重同步：跳过不合理长度，重新寻找帧头。
     */
    fun extractFrames(stream: ByteArray, maxLen: Int = 65536): List<ByteArray> {
        val frames = ArrayList<ByteArray>()
        var i = 0
        val n = stream.size
        while (i + 4 <= n) {
            val len = ((stream[i].toInt() and 0xff) shl 24) or
                    ((stream[i + 1].toInt() and 0xff) shl 16) or
                    ((stream[i + 2].toInt() and 0xff) shl 8) or
                    (stream[i + 3].toInt() and 0xff)
            if (len in 2..maxLen && i + 4 + len <= n) {
                val frame = stream.copyOfRange(i + 4, i + 4 + len)
                frames.add(frame)
                i += 4 + len
            } else {
                i++ // 重同步：逐字节滑动
            }
        }
        return frames
    }

    // ---------- protobuf 解码 ----------

    /** 解码 protobuf 为 fieldNumber -> 值列表。 */
    fun decodePb(data: ByteArray): Map<Int, List<PbVal>> {
        val map = LinkedHashMap<Int, MutableList<PbVal>>()
        var i = 0
        val n = data.size
        while (i < n) {
            val key = readVarint(data, i) ?: break
            i = key.second
            val field = (key.first ushr 3).toInt()
            val wire = (key.first and 7).toInt()
            when (wire) {
                0 -> { // varint
                    val v = readVarint(data, i) ?: break
                    i = v.second
                    map.getOrPut(field) { ArrayList() }.add(PbVal.V(v.first))
                }
                1 -> { // 64-bit
                    if (i + 8 > n) break
                    map.getOrPut(field) { ArrayList() }.add(PbVal.B(data.copyOfRange(i, i + 8)))
                    i += 8
                }
                2 -> { // length-delimited
                    val l = readVarint(data, i) ?: break
                    i = l.second
                    val len = l.first.toInt()
                    if (len < 0 || i + len > n) break
                    map.getOrPut(field) { ArrayList() }.add(PbVal.B(data.copyOfRange(i, i + len)))
                    i += len
                }
                5 -> { // 32-bit
                    if (i + 4 > n) break
                    map.getOrPut(field) { ArrayList() }.add(PbVal.B(data.copyOfRange(i, i + 4)))
                    i += 4
                }
                else -> break // wire type 3/4 已废弃，跳过
            }
        }
        return map
    }

    private fun readVarint(data: ByteArray, start: Int): Pair<Long, Int>? {
        var result = 0L
        var shift = 0
        var i = start
        while (i < data.size && shift < 64) {
            val b = data[i].toInt() and 0xff
            result = result or ((b and 0x7f).toLong() shl shift)
            i++
            if (b and 0x80 == 0) return result to i
            shift += 7
        }
        return null
    }

    // ---------- 字段提取 ----------

    /** 取 field 的 varint 值（第一个）。 */
    private fun vi(m: Map<Int, List<PbVal>>, f: Int): Long? =
        m[f]?.firstNotNullOfOrNull { (it as? PbVal.V)?.v }

    /** 取 field 的 string 值（第一个）。 */
    private fun str(m: Map<Int, List<PbVal>>, f: Int): String? =
        m[f]?.firstNotNullOfOrNull { v ->
            if (v is PbVal.B) String(v.b, Charsets.UTF_8) else null
        }

    /** 取 field 的 bytes 值（第一个）。 */
    private fun bytes(m: Map<Int, List<PbVal>>, f: Int): ByteArray? =
        m[f]?.firstNotNullOfOrNull { (it as? PbVal.B)?.b }

    /** 解析单帧。 */
    fun parseFrame(frame: ByteArray): Frame? {
        val outer = decodePb(frame)
        val header = bytes(outer, 1)?.let { decodePb(it) } ?: return null
        val cid = str(header, 7) ?: return null
        val type = vi(header, 1) ?: 0
        val body = bytes(outer, 2)?.let { decodePb(it) } ?: emptyMap()
        return Frame(cid, type, body, frame)
    }

    /** 从一帧里提取所有身份线索。 */
    fun extractRoles(frame: Frame): List<RoleHit> {
        val hits = ArrayList<RoleHit>()
        val body = frame.body
        when (frame.cid) {
            "10203" -> {
                // body.field6 = {1:userId, 2:roleId}
                bytes(body, 6)?.let { sub ->
                    val m = decodePb(sub)
                    val uid = vi(m, 1)
                    val rid = vi(m, 2)?.toInt()
                    if (uid != null && rid != null && uid > 0) {
                        hits.add(RoleHit(uid, rid, frame.cid))
                    }
                }
            }
            "10239" -> {
                // body.field4 = {1:userId, 2:roleId}
                bytes(body, 4)?.let { sub ->
                    val m = decodePb(sub)
                    val uid = vi(m, 1)
                    val rid = vi(m, 2)?.toInt()
                    if (uid != null && rid != null && uid > 0) {
                        hits.add(RoleHit(uid, rid, frame.cid))
                    }
                }
            }
            "10245" -> {
                // body.field2[] = {1:roleId, 2:角色名, 3:人数}  —— 板子配置，不含 userId
                body[2]?.forEach { v ->
                    if (v is PbVal.B) {
                        val m = decodePb(v.b)
                        val rid = vi(m, 1)?.toInt()
                        val name = str(m, 2)
                        val count = vi(m, 3)?.toInt()
                        if (rid != null) {
                            // 板子信息单独处理，这里占位 userId=-1 表示板子条目
                            hits.add(RoleHit(-1L, rid, "10245"))
                        }
                    }
                }
            }
        }
        return hits
    }

    /** 从原始字节流直接提取身份线索（切帧 + 解析一步到位）。 */
    fun extractRolesFromStream(stream: ByteArray): List<RoleHit> {
        val hits = ArrayList<RoleHit>()
        for (f in extractFrames(stream)) {
            val frame = parseFrame(f) ?: continue
            hits.addAll(extractRoles(frame))
        }
        return hits
    }

    /** 调试：把帧打印成可读文本。 */
    fun dumpFrame(frame: Frame): String {
        val sb = StringBuilder()
        sb.append("cid=").append(frame.cid).append(" type=").append(frame.type)
        for ((f, vals) in frame.body) {
            sb.append("  f").append(f).append("=")
            for (v in vals) {
                when (v) {
                    is PbVal.V -> sb.append(v.v).append(",")
                    is PbVal.B -> {
                        if (v.b.size < 64) {
                            sb.append("[B:").append(v.b.size).append("] ")
                            val s = String(v.b, Charsets.UTF_8)
                            if (s.any { it.code in 32..126 } && s.length < 40) sb.append("'").append(s).append("'")
                        } else {
                            sb.append("[B:").append(v.b.size).append("]")
                        }
                        sb.append(",")
                    }
                }
            }
            sb.append("; ")
        }
        return sb.toString()
    }
}
