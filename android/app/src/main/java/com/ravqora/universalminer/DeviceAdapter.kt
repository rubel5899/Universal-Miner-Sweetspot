package com.ravqora.universalminer

import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.recyclerview.widget.RecyclerView
import com.ravqora.universalminer.databinding.ItemDeviceBinding

class DeviceAdapter(private val onClick: (Device) -> Unit) : RecyclerView.Adapter<DeviceAdapter.VH>() {
    private val items = mutableListOf<Device>()

    fun submit(list: List<Device>) {
        items.clear()
        items.addAll(list.sortedBy { it.ip })
        notifyDataSetChanged()
    }

    fun add(device: Device) {
        if (items.none { it.ip == device.ip }) {
            items.add(device)
            items.sortBy { it.ip }
            notifyDataSetChanged()
        }
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
        val b = ItemDeviceBinding.inflate(LayoutInflater.from(parent.context), parent, false)
        return VH(b)
    }

    override fun getItemCount() = items.size
    override fun onBindViewHolder(holder: VH, position: Int) = holder.bind(items[position])

    inner class VH(private val b: ItemDeviceBinding) : RecyclerView.ViewHolder(b.root) {
        fun bind(d: Device) {
            b.deviceName.text = "${d.name} (${d.ip})"
            val parts = listOf(d.model, d.hashrate, d.temp, d.power).filter { it.isNotBlank() }
            b.deviceInfo.text = if (parts.isEmpty()) "Tap to view details" else parts.joinToString(" ? ")
            b.root.setOnClickListener { onClick(d) }
        }
    }
}
