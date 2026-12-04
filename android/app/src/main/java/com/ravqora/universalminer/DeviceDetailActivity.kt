package com.ravqora.universalminer

import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.ravqora.universalminer.databinding.ActivityDeviceDetailBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

class DeviceDetailActivity : AppCompatActivity() {
    private lateinit var b: ActivityDeviceDetailBinding
    private var ip: String = ""

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        b = ActivityDeviceDetailBinding.inflate(layoutInflater)
        setContentView(b.root)
        ip = intent.getStringExtra("ip").orEmpty()
        val name = intent.getStringExtra("name").orEmpty().ifBlank { "Miner" }
        b.title.text = name
        b.subtitle.text = ip
        b.refreshBtn.setOnClickListener { load() }
        load()
    }

    private fun load() {
        if (ip.isBlank()) { b.detailText.text = "Missing IP address."; return }
        b.detailText.text = getString(R.string.status_loading)
        lifecycleScope.launch {
            val res = withContext(Dispatchers.IO) { MinerApi.fetchSystemInfo(ip) }
            b.detailText.text = res.fold(
                onSuccess = { format(it) },
                onFailure = { getString(R.string.status_error) + "\n\n" + (it.message ?: "") }
            )
        }
    }

    private fun format(o: JSONObject): String {
        fun num(key: String, suffix: String = ""): String {
            val v = o.optDouble(key, Double.NaN)
            return if (v.isNaN()) "n/a" else String.format("%.2f%s", v, suffix)
        }
        fun str(key: String): String = o.optString(key, "n/a").ifBlank { "n/a" }
        return buildString {
            appendLine("Hostname: ${str("hostname")}")
            appendLine("Model: ${str("ASICModel")}")
            appendLine("Device: ${str("deviceModel")}")
            appendLine("Firmware: ${str("version")}")
            appendLine("Hashrate: ${num("hashRate", " GH/s")}")
            appendLine("Power: ${num("power", " W")}")
            appendLine("Temp: ${num("temp", " C")}")
            appendLine("Voltage: ${num("voltage", " mV")}")
            appendLine("Frequency: ${num("frequency", " MHz")}")
            appendLine("Fan: ${num("fanspeed", " %")}")
            appendLine("Uptime: ${str("uptimeSeconds")} s")
            appendLine("Shares accepted: ${str("sharesAccepted")}")
            appendLine("Shares rejected: ${str("sharesRejected")}")
            appendLine()
            appendLine("Supported actions in this Android companion: discover local AxeOS devices, view live status, refresh.")
            appendLine("Advanced sweep/apply controls remain in the desktop Universal Miner Sweetspot app to avoid unsafe remote changes from mobile.")
        }
    }
}
