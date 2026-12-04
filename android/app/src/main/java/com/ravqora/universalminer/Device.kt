package com.ravqora.universalminer

data class Device(
    val ip: String,
    val name: String = "Miner",
    val model: String = "",
    val hashrate: String = "",
    val temp: String = "",
    val power: String = ""
)
