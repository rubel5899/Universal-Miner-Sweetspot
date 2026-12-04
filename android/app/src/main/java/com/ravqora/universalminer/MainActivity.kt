package com.ravqora.universalminer

import android.content.Intent
import android.os.Bundle
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.ravqora.universalminer.databinding.ActivityMainBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit

class MainActivity : AppCompatActivity() {
    private lateinit var b: ActivityMainBinding
    private val adapter = DeviceAdapter { openDevice(it) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        b = ActivityMainBinding.inflate(layoutInflater)
        setContentView(b.root)
        b.deviceList.layoutManager = LinearLayoutManager(this)
        b.deviceList.adapter = adapter

        b.addBtn.setOnClickListener {
            val ip = b.ipInput.text.toString().trim()
            if (!isIpv4(ip)) { toast("Enter a valid IPv4 address"); return@setOnClickListener }
            probeAndAdd(ip)
        }
        b.scanBtn.setOnClickListener { scanNetwork() }
    }

    private fun openDevice(d: Device) {
        val i = Intent(this, DeviceDetailActivity::class.java)
        i.putExtra("ip", d.ip)
        i.putExtra("name", d.name)
        startActivity(i)
    }

    private fun probeAndAdd(ip: String) {
        b.statusText.text = "Checking $ip?"
        lifecycleScope.launch {
            val device = withContext(Dispatchers.IO) { MinerApi.probe(ip) }
            if (device != null) {
                adapter.add(device)
                b.statusText.text = "Found ${device.name} at ${device.ip}"
            } else {
                b.statusText.text = "No AxeOS device responded at $ip"
            }
        }
    }

    private fun scanNetwork() {
        val baseIp = b.ipInput.text.toString().trim()
        val prefix = when {
            isIpv4(baseIp) -> baseIp.substringBeforeLast(".")
            else -> "192.168.1"
        }
        b.statusText.text = getString(R.string.scan_running) + " ($prefix.1-254)"
        b.scanBtn.isEnabled = false
        lifecycleScope.launch {
            val found = withContext(Dispatchers.IO) {
                val sem = Semaphore(32)
                (1..254).map { i ->
                    async {
                        sem.withPermit { MinerApi.probe("$prefix.$i") }
                    }
                }.awaitAll().filterNotNull()
            }
            found.forEach { adapter.add(it) }
            b.statusText.text = if (found.isEmpty()) "No AxeOS devices found on $prefix.0/24" else "Found ${found.size} device(s)"
            b.scanBtn.isEnabled = true
        }
    }

    private fun isIpv4(s: String): Boolean =
        Regex("^((25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.){3}(25[0-5]|2[0-4]\\d|[01]?\\d\\d?)$").matches(s)

    private fun toast(msg: String) = Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
}
