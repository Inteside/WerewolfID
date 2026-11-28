package com.wolfid

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.RadioButton
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView

class MainActivity : AppCompatActivity() {

    companion object {
        const val VPN_REQUEST = 100
    }

    private lateinit var rbRoot: RadioButton
    private lateinit var rbNoRoot: RadioButton
    private lateinit var btnToggle: Button
    private lateinit var tvStatus: TextView
    private lateinit var rv: RecyclerView
    private lateinit var adapter: IdentityAdapter

    private var sniffing = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        rbRoot = findViewById(R.id.rbRoot)
        rbNoRoot = findViewById(R.id.rbNoRoot)
        btnToggle = findViewById(R.id.btnToggle)
        tvStatus = findViewById(R.id.tvStatus)
        rv = findViewById(R.id.rv)

        adapter = IdentityAdapter()
        rv.layoutManager = LinearLayoutManager(this)
        rv.adapter = adapter

        IdentityStore.onUpdate = { adapter.refresh() }

        btnToggle.setOnClickListener {
            if (sniffing) {
                stopSniff()
            } else {
                startSniff()
            }
        }
    }

    private fun startSniff() {
        IdentityStore.clear()
        if (rbRoot.isChecked) {
            RootSnifferService.start(this)
            sniffing = true
            setSniffing(true)
            tvStatus.text = "root 模式抓包中，抓 tcp:6656 明文…"
        } else {
            val intent = VpnSniffer.prepare(this)
            if (intent != null) {
                startActivityForResult(intent, VPN_REQUEST)
            } else {
                VpnSniffer.start(this)
                sniffing = true
                setSniffing(true)
                tvStatus.text = "免root 模式抓包中（VPN），抓 tcp:6656 明文…"
            }
        }
    }

    private fun stopSniff() {
        RootSnifferService.stop(this)
        VpnSniffer.stop(this)
        sniffing = false
        setSniffing(false)
        tvStatus.text = "已停止"
    }

    private fun setSniffing(on: Boolean) {
        btnToggle.text = if (on) "停止抓包" else "开始抓包"
        rbRoot.isEnabled = !on
        rbNoRoot.isEnabled = !on
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == VPN_REQUEST) {
            if (resultCode == Activity.RESULT_OK) {
                VpnSniffer.start(this)
                sniffing = true
                setSniffing(true)
                tvStatus.text = "免root 模式抓包中（VPN），抓 tcp:6656 明文…"
            } else {
                Toast.makeText(this, "需要 VPN 授权才能免root抓包", Toast.LENGTH_LONG).show()
            }
        }
    }
}

class IdentityAdapter : RecyclerView.Adapter<IdentityAdapter.VH>() {

    inner class VH(view: View) : RecyclerView.ViewHolder(view) {
        val tvSeat: TextView = view.findViewById(R.id.tvSeat)
        val tvUid: TextView = view.findViewById(R.id.tvUid)
        val tvNick: TextView = view.findViewById(R.id.tvNick)
        val tvRole: TextView = view.findViewById(R.id.tvRole)
    }

    override fun onCreateViewHolder(parent: android.view.ViewGroup, viewType: Int): VH {
        val v = android.view.LayoutInflater.from(parent.context)
            .inflate(R.layout.item_identity, parent, false)
        return VH(v)
    }

    override fun onBindViewHolder(holder: VH, position: Int) {
        val players = IdentityStore.allPlayers()
        val p = players[position]
        holder.tvSeat.text = if (p.seat > 0) "${p.seat}号" else "?"
        holder.tvUid.text = p.userId.toString()
        holder.tvNick.text = p.nick.ifEmpty { IdentityStore.userInfo[p.userId]?.first ?: "" }
        holder.tvRole.text = p.roleId?.let { RoleDb.name(it) } ?: "未暴露"
        holder.tvRole.setTextColor(
            when {
                p.roleId == null -> 0xFF888888.toInt()
                RoleDb.isWolf(p.roleId!!) -> 0xFFFF4444.toInt()
                else -> 0xFF44FF88.toInt()
            }
        )
    }

    override fun getItemCount(): Int = IdentityStore.allPlayers().size

    fun refresh() {
        notifyDataSetChanged()
    }
}
