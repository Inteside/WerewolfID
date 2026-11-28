package com.wolfid

import android.os.Handler
import android.os.Looper
import java.util.concurrent.ConcurrentHashMap

/** 全局身份线索存储 + UI 更新广播。 */
object IdentityStore {

    data class Player(
        val userId: Long,
        val seat: Int = -1,
        val nick: String = "",
        val roleId: Int? = null
    )

    data class SeatInfo(
        val userId: Long,
        val seat: Int,
        val avatar: String = "",
        val nick: String = ""
    )

    // userId -> Player
    private val players = ConcurrentHashMap<Long, Player>()
    // seat -> userId 映射（来自 cid 10101/10105/10107/10108）
    val seatToUser = ConcurrentHashMap<Int, Long>()
    // 玩家资料（cid 35：field2=userId, field3=昵称, field4=头像）
    val userInfo = ConcurrentHashMap<Long, Pair<String, String>>()

    private val handler = Handler(Looper.getMainLooper())
    var onUpdate: (() -> Unit)? = null

    fun addRole(userId: Long, roleId: Int, cid: String) {
        if (userId <= 0) return
        val old = players[userId]
        players[userId] = Player(
            userId = userId,
            seat = old?.seat ?: seatOf(userId),
            nick = old?.nick ?: userInfo[userId]?.first ?: "",
            roleId = roleId
        )
        notifyUpdate()
    }

    fun addSeat(seat: Int, userId: Long) {
        if (seat <= 0 || userId <= 0) return
        seatToUser[seat] = userId
        val old = players[userId]
        if (old != null) {
            players[userId] = old.copy(seat = seat)
        }
    }

    fun addUserInfo(userId: Long, nick: String, avatar: String) {
        if (userId <= 0) return
        userInfo[userId] = nick to avatar
        val old = players[userId]
        if (old != null) {
            players[userId] = old.copy(nick = nick)
        }
    }

    fun seatOf(userId: Long): Int {
        for ((s, u) in seatToUser) if (u == userId) return s
        return -1
    }

    fun seatNick(seat: Int): String {
        val uid = seatToUser[seat] ?: return ""
        return userInfo[uid]?.first ?: ""
    }

    fun seatUid(seat: Int): Long = seatToUser[seat] ?: -1

    fun allPlayers(): List<Player> = players.values.sortedBy { it.seat }

    fun knownPlayers(): List<Player> = players.values.filter { it.roleId != null }.sortedBy { it.seat }

    fun unknownSeats(maxSeat: Int): List<Int> {
        val known = seatToUser.keys
        return (1..maxSeat).filter { it !in known || players[seatToUser[it]]?.roleId == null }
    }

    fun clear() {
        players.clear()
        seatToUser.clear()
        userInfo.clear()
        notifyUpdate()
    }

    private fun notifyUpdate() {
        handler.post { onUpdate?.invoke() }
    }
}
