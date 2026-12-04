package com.ravqora.universalminer

import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.util.concurrent.TimeUnit

object MinerApi {
    private val client = OkHttpClient.Builder()
        .connectTimeout(2, TimeUnit.SECONDS)
        .readTimeout(3, TimeUnit.SECONDS)
        .build()

    fun fetchSystemInfo(ip: String): Result<JSONObject> = runCatching {
        val url = "http://$ip/api/system/info"
        val req = Request.Builder().url(url).get().build()
        client.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) error("HTTP ${resp.code}")
            val body = resp.body?.string().orEmpty()
            JSONObject(body)
        }
    }

    fun probe(ip: String): Device? {
        val res = fetchSystemInfo(ip)
        val obj = res.getOrNull() ?: return null
        val name = obj.optString("hostname", obj.optString("deviceModel", "Miner"))
        val model = obj.optString("ASICModel", obj.optString("deviceModel", ""))
        val hr = obj.optDouble("hashRate", Double.NaN)
        val temp = obj.optDouble("temp", Double.NaN)
        val power = obj.optDouble("power", Double.NaN)
        return Device(
            ip = ip,
            name = if (name.isBlank()) "Miner $ip" else name,
            model = model,
            hashrate = if (hr.isNaN()) "" else String.format("%.2f GH/s", hr),
            temp = if (temp.isNaN()) "" else String.format("%.1f ?C", temp),
            power = if (power.isNaN()) "" else String.format("%.2f W", power)
        )
    }
}
