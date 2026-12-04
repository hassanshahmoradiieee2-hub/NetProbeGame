
package com.netprobe.gametest

import java.util.Locale
import kotlin.math.abs

/**
 * Latency and jitter analysis from PCAP timestamps.
 *
 * UDP inter-arrival variation is not real ping or confirmed packet loss.
 * TCP SYN/SYN-ACK RTT measures connection setup time only.
 */
object Latency {

    private data class StreamKey(
        val protocol: Int,
        val ip: String,
        val port: Int,
        val outbound: Boolean
    )

    private data class Metrics(
        val count: Int,
        val durationMs: Double,
        val meanMs: Double,
        val p95Ms: Double,
        val maxMs: Double,
        val jitterMs: Double
    )

    private fun f(value: Double): String =
        String.format(Locale.US, "%.1f", value)

    private fun percentile(
        values: List<Double>,
        percent: Double
    ): Double {
        if (values.isEmpty()) return 0.0

        val sorted = values.sorted()
        val index = ((sorted.size - 1) * percent)
            .toInt()
            .coerceIn(0, sorted.lastIndex)

        return sorted[index]
    }

    private fun calculateMetrics(
        timestamps: List<Double>
    ): Metrics? {

        if (timestamps.size < 5) return null

        val sorted = timestamps.sorted()

        val gaps = (1 until sorted.size)
            .map {
                (sorted[it] - sorted[it - 1]) * 1000.0
            }
            .filter { it >= 0.0 }

        if (gaps.size < 4) return null

        val jitter = if (gaps.size > 1) {
            (1 until gaps.size)
                .map {
                    abs(gaps[it] - gaps[it - 1])
                }
                .average()
        } else {
            0.0
        }

        return Metrics(
            count = sorted.size,
            durationMs =
                (sorted.last() - sorted.first()) * 1000.0,
            meanMs = gaps.average(),
            p95Ms = percentile(gaps, 0.95),
            maxMs = gaps.maxOrNull() ?: 0.0,
            jitterMs = jitter
        )
    }

    fun analyze(packets: List<Pkt>): List<Row> {

        if (packets.isEmpty()) return emptyList()

        val local = Pcap.findLocal(packets)

        if (local == null) {
            return listOf(
                Row(
                    "LATENCY",
                    "INCONCLUSIVE",
                    "Could not identify local host.",
                    detailFa =
                        "میزبان محلی در فایل PCAP قابل تشخیص نبود."
                )
            )
        }

        val streams =
            LinkedHashMap<StreamKey, MutableList<Double>>()

        for (packet in packets) {

            if (packet.proto != 17 &&
                packet.proto != 6
            ) continue

            val outbound = packet.src == local

            if (!outbound && packet.dst != local) continue

            val ip = if (outbound) {
                packet.dst
            } else {
                packet.src
            }

            val port = if (outbound) {
                packet.dp
            } else {
                packet.sp
            }

            if (Pcap.isPrivate(ip)) continue

            val key = StreamKey(
                packet.proto,
                ip,
                port,
                outbound
            )

            streams.getOrPut(key) {
                ArrayList()
            }.add(packet.t)
        }

        val rows = ArrayList<Row>()

        val udpMetrics = streams.entries
            .filter { it.key.protocol == 17 }
            .mapNotNull { entry ->
                val result =
                    calculateMetrics(entry.value)

                if (result == null) {
                    null
                } else {
                    Pair(entry.key, result)
                }
            }
            .sortedByDescending {
                it.second.jitterMs
            }

        rows.add(
            Row(
                "LATENCY / JITTER",
                if (udpMetrics.isEmpty()) {
                    "FEW_PACKETS"
                } else {
                    "INFO"
                },
                "UDP timing analysis. Interval variation is not true ping or confirmed packet loss.",
                detailFa =
                    "تحلیل زمان‌بندی بسته‌ها انجام شد. " +
                    "تغییر فاصله بسته‌های UDP معادل Ping واقعی " +
                    "یا Packet Loss قطعی نیست."
            )
        )

        /*
         * TCP handshake RTT:
         * Match outgoing SYN with incoming SYN-ACK.
         */

        val pending =
            HashMap<String, ArrayDeque<Double>>()

        val tcpRtt =
            LinkedHashMap<String, MutableList<Double>>()

        for (packet in packets.sortedBy { it.t }) {

            if (packet.proto != 6) continue

            val outbound = packet.src == local

            if (!outbound && packet.dst != local) continue

            val ip = if (outbound) {
                packet.dst
            } else {
                packet.src
            }

            val port = if (outbound) {
                packet.dp
            } else {
                packet.sp
            }

            if (Pcap.isPrivate(ip)) continue

            val key = "$ip:$port"

            if (
                outbound &&
                (packet.flags and 0x12) == 0x02
            ) {

                pending.getOrPut(key) {
                    ArrayDeque()
                }.addLast(packet.t)

            } else if (
                !outbound &&
                (packet.flags and 0x12) == 0x12
            ) {

                val queue = pending[key]

                if (queue != null && queue.isNotEmpty()) {

                    val sentAt = queue.removeFirst()

                    val rtt =
                        (packet.t - sentAt) * 1000.0

                    if (rtt in 0.0..120000.0) {
                        tcpRtt.getOrPut(key) {
                            ArrayList()
                        }.add(rtt)
                    }
                }
            }
        }

        for (
            (key, values) in
            tcpRtt.entries
                .sortedByDescending { it.value.size }
                .take(8)
        ) {

            if (values.isEmpty()) continue

            val sorted = values.sorted()

            val jitter = if (values.size > 1) {
                (1 until values.size)
                    .map {
                        abs(values[it] - values[it - 1])
                    }
                    .average()
            } else {
                0.0
            }

            rows.add(
                Row(
                    "TCP RTT $key",
                    "INFO",
                    "TCP handshake RTT to $key: " +
                    "n=${values.size}, " +
                    "min=${f(sorted.first())} ms, " +
                    "avg=${f(values.average())} ms, " +
                    "p95=${f(percentile(values, 0.95))} ms, " +
                    "max=${f(sorted.last())} ms. " +
                    "This is connection setup time, not continuous game ping.",
                    detailFa =
                        "RTT هندشیک TCP تا $key: " +
                        "تعداد ${values.size}، " +
                        "کمینه ${f(sorted.first())}، " +
                        "میانگین ${f(values.average())}، " +
                        "صدک ۹۵ برابر ${f(percentile(values, 0.95))} " +
                        "و بیشینه ${f(sorted.last())} میلی‌ثانیه. " +
                        "این زمان مربوط به برقراری اتصال TCP است، " +
                        "نه Ping پیوسته بازی."
                )
            )
        }

        /*
         * UDP packet interval analysis.
         */

        for ((key, metric) in udpMetrics.take(12)) {

            val direction = if (key.outbound) {
                "outbound"
            } else {
                "inbound"
            }

            val directionFa = if (key.outbound) {
                "ارسالی از گوشی"
            } else {
                "دریافتی به گوشی"
            }

            val verdict = when {
                metric.jitterMs >= 50.0 ||
                metric.p95Ms >= 500.0 ->
                    "TIMING_VARIATION_HIGH"

                metric.jitterMs >= 20.0 ||
                metric.p95Ms >= 200.0 ->
                    "TIMING_VARIATION"

                else ->
                    "INFO"
            }

            rows.add(
                Row(
                    "UDP timing ${key.ip}:${key.port}",
                    verdict,
                    "UDP $direction: " +
                    "n=${metric.count}, " +
                    "duration=${f(metric.durationMs)} ms, " +
                    "mean interval=${f(metric.meanMs)} ms, " +
                    "p95 interval=${f(metric.p95Ms)} ms, " +
                    "max interval=${f(metric.maxMs)} ms, " +
                    "interval variation=${f(metric.jitterMs)} ms. " +
                    "This alone cannot prove packet loss or ping spikes.",
                    detailFa =
                        "UDP ($directionFa) با مقصد " +
                        "${key.ip}:${key.port}: " +
                        "تعداد ${metric.count}، " +
                        "مدت ${f(metric.durationMs)} میلی‌ثانیه، " +
                        "فاصله متوسط بسته‌ها ${f(metric.meanMs)}، " +
                        "صدک ۹۵ فاصله ${f(metric.p95Ms)}، " +
                        "بیشترین فاصله ${f(metric.maxMs)} و " +
                        "تغییرات فاصله متوالی " +
                        "${f(metric.jitterMs)} میلی‌ثانیه. " +
                        "این شاخص به‌تنهایی Packet Loss یا " +
                        "جهش Ping را ثابت نمی‌کند."
                )
            )
        }

        if (
            udpMetrics.isEmpty() &&
            tcpRtt.isEmpty()
        ) {

            rows.add(
                Row(
                    "LATENCY",
                    "FEW_PACKETS",
                    "Not enough UDP timestamps or TCP handshake pairs. Capture from the beginning of the game connection.",
                    detailFa =
                        "نمونه کافی از بسته‌های UDP یا " +
                        "جفت SYN/SYN-ACK پیدا نشد. " +
                        "ضبط را از ابتدای اتصال بازی آغاز کنید."
                )
            )
        }

        return rows
    }
}
