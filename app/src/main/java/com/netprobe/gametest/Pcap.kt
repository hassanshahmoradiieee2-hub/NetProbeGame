package com.netprobe.gametest

import java.net.InetAddress
import java.util.Locale
import kotlin.math.abs
import kotlin.math.max

class Pkt(
    val t: Double, val proto: Int, val src: String, val sp: Int,
    val dst: String, val dp: Int, val payload: ByteArray, val flags: Int, val len: Int,
    val seq: Long = 0L, val ttl: Int = 0
)

object Pcap {
    private class R(val b: ByteArray, var le: Boolean) {
        fun u16(o: Int): Int =
            if (le) (b[o].toInt() and 255) or ((b[o + 1].toInt() and 255) shl 8)
            else ((b[o].toInt() and 255) shl 8) or (b[o + 1].toInt() and 255)

        fun u32(o: Int): Long =
            if (le) u16(o).toLong() or (u16(o + 2).toLong() shl 16)
            else (u16(o).toLong() shl 16) or u16(o + 2).toLong()
    }

    private fun be16(b: ByteArray, o: Int) = ((b[o].toInt() and 255) shl 8) or (b[o + 1].toInt() and 255)

    private fun ip4(b: ByteArray, o: Int) =
        "${b[o].toInt() and 255}.${b[o + 1].toInt() and 255}.${b[o + 2].toInt() and 255}.${b[o + 3].toInt() and 255}"

    private fun ip6(b: ByteArray, o: Int): String =
        InetAddress.getByAddress(b.copyOfRange(o, o + 16)).hostAddress ?: ""

    fun parse(b: ByteArray): List<Pkt> {
        if (b.size < 24) return emptyList()
        if (b[0] == 0x0A.toByte() && b[1] == 0x0D.toByte() && b[2] == 0x0D.toByte() && b[3] == 0x0A.toByte())
            return parseNg(b)
        return parseClassic(b)
    }

    private fun parseClassic(b: ByteArray): List<Pkt> {
        val out = ArrayList<Pkt>()
        val r = R(b, true)
        val m = r.u32(0)
        val (le, nano) = when (m) {
            0xa1b2c3d4L -> Pair(true, false)
            0xd4c3b2a1L -> Pair(false, false)
            0xa1b23c4dL -> Pair(true, true)
            0x4d3cb2a1L -> Pair(false, true)
            else -> return emptyList()
        }
        r.le = le
        val link = (r.u32(20) and 0xFFFF).toInt()
        var o = 24
        while (o + 16 <= b.size) {
            val sec = r.u32(o)
            val frac = r.u32(o + 4)
            val cap = r.u32(o + 8).toInt()
            o += 16
            if (cap < 0 || o + cap > b.size) break
            val t = sec.toDouble() + frac.toDouble() / (if (nano) 1e9 else 1e6)
            decode(b, o, cap, link, t)?.let { out.add(it) }
            o += cap
        }
        return out
    }

    private fun parseNg(b: ByteArray): List<Pkt> {
        val out = ArrayList<Pkt>()
        val r = R(b, true)
        val links = ArrayList<Int>()
        val ticks = ArrayList<Double>()
        var o = 0
        while (o + 12 <= b.size) {
            val type = r.u32(o)
            if (type == 0x0A0D0D0AL) {
                r.le = (R(b, true).u32(o + 8) == 0x1A2B3C4DL)
            }
            val tlen = r.u32(o + 4).toInt()
            if (tlen < 12 || o + tlen > b.size) break
            if (type == 1L) {
                val link = r.u16(o + 8)
                var tick = 1e-6
                var q = o + 16
                while (q + 4 <= o + tlen - 4) {
                    val code = r.u16(q)
                    val ol = r.u16(q + 2)
                    if (code == 0) break
                    if (code == 9 && ol >= 1) {
                        val v = b[q + 4].toInt() and 255
                        tick = if ((v and 0x80) != 0) Math.pow(2.0, -(v and 0x7F).toDouble())
                        else Math.pow(10.0, -v.toDouble())
                    }
                    q += 4 + ((ol + 3) / 4) * 4
                }
                links.add(link); ticks.add(tick)
            } else if (type == 6L && tlen >= 32) {
                val ifid = r.u32(o + 8).toInt()
                val ts = (r.u32(o + 12) shl 32) or r.u32(o + 16)
                val cap = r.u32(o + 20).toInt()
                if (ifid in links.indices && cap >= 0 && o + 28 + cap <= o + tlen) {
                    decode(b, o + 28, cap, links[ifid], ts.toDouble() * ticks[ifid])?.let { out.add(it) }
                }
            }
            o += tlen
        }
        return out
    }

    private fun decode(b: ByteArray, off: Int, len: Int, link: Int, t: Double): Pkt? {
        var p = off
        val end = off + len
        when (link) {
            101, 12, 228, 229 -> {}
            1 -> {
                if (len < 14) return null
                var et = be16(b, p + 12)
                p += 14
                while ((et == 0x8100 || et == 0x88A8) && p + 4 <= end) { et = be16(b, p + 2); p += 4 }
                if (et != 0x0800 && et != 0x86DD) return null
            }
            113 -> {
                if (len < 16) return null
                val et = be16(b, p + 14)
                p += 16
                if (et != 0x0800 && et != 0x86DD) return null
            }
            276 -> {
                if (len < 20) return null
                val et = be16(b, p)
                p += 20
                if (et != 0x0800 && et != 0x86DD) return null
            }
            0 -> p += 4
            else -> return null
        }
        if (p >= end) return null
        val v = (b[p].toInt() and 0xF0) shr 4
        if (v == 4) {
            if (end - p < 20) return null
            val ihl = (b[p].toInt() and 15) * 4
            val ttl = b[p + 8].toInt() and 255
            val proto = b[p + 9].toInt() and 255
            if ((be16(b, p + 6) and 0x1FFF) != 0) return null
            val total = be16(b, p + 2)
            val ipEnd = if (total >= ihl && p + total <= end) p + total else end
            return l4(b, p + ihl, ipEnd, proto, ip4(b, p + 12), ip4(b, p + 16), t, ttl)
        }
        if (v == 6) {
            if (end - p < 40) return null
            val ttl = b[p + 7].toInt() and 255
            var nh = b[p + 6].toInt() and 255
            var q = p + 40
            while ((nh == 0 || nh == 43 || nh == 60) && q + 8 <= end) {
                val l = (b[q + 1].toInt() and 255) * 8 + 8
                nh = b[q].toInt() and 255
                q += l
            }
            return l4(b, q, end, nh, ip6(b, p + 8), ip6(b, p + 24), t, ttl)
        }
        return null
    }

    private fun l4(b: ByteArray, s: Int, e: Int, proto: Int, src: String, dst: String, t: Double, ttl: Int): Pkt? {
        if (proto == 17 && e - s >= 8) {
            val ulen = be16(b, s + 4)
            val pe = if (ulen >= 8 && s + ulen <= e) s + ulen else e
            val ps = s + 8
            val keep = minOf(pe, ps + 1400)
            return Pkt(t, 17, src, be16(b, s), dst, be16(b, s + 2), b.copyOfRange(ps, keep), 0, pe - ps, 0L, ttl)
        }
        if (proto == 6 && e - s >= 20) {
            val doff = ((b[s + 12].toInt() and 0xF0) shr 4) * 4
            val flags = b[s + 13].toInt() and 255
            val seq = (be16(b, s + 4).toLong() shl 16) or be16(b, s + 6).toLong()
            val ps = s + doff
            val n = if (ps <= e) e - ps else 0
            val keep = if (n >= 6 && b[ps] == 0x16.toByte() && b[ps + 5] == 1.toByte()) minOf(n, 700) else minOf(n, 6)
            val payload = if (ps <= e) b.copyOfRange(ps, ps + keep) else ByteArray(0)
            return Pkt(t, 6, src, be16(b, s), dst, be16(b, s + 2), payload, flags, n, seq, ttl)
        }
        if (proto == 1 && e - s >= 8 + 24) {
            val type = b[s].toInt() and 255
            if (type != 3) return null
            val code = b[s + 1].toInt() and 255
            val o = s + 8
            if ((b[o].toInt() and 0xF0) != 0x40) return null
            val oihl = (b[o].toInt() and 15) * 4
            if (o + oihl + 4 > e) return null
            val oproto = b[o + 9].toInt() and 255
            val odst = ip4(b, o + 16)
            val odp = if (oproto == 6 || oproto == 17) be16(b, o + oihl + 2) else 0
            return Pkt(t, 1, src, code, odst, odp, ByteArray(0), type, 0, 0L, ttl)
        }
        return null
    }

    fun isPrivate(ip: String): Boolean {
        if (ip.contains(':')) {
            return ip.startsWith("fe80") || ip.startsWith("fc") || ip.startsWith("fd") ||
                ip.startsWith("ff") || ip == "0:0:0:0:0:0:0:1"
        }
        val p = ip.split(".").map { it.toIntOrNull() ?: 0 }
        if (p.size != 4) return true
        val a = p[0]
        val b = p[1]
        return a == 10 || a == 0 || a == 127 || a >= 224 ||
            (a == 172 && b in 16..31) || (a == 192 && b == 168) ||
            (a == 169 && b == 254) || (a == 100 && b in 64..127)
    }

    class Acc(val proto: Int, val ip: String, val port: Int) {
        var sent = 0; var recv = 0; var sb = 0L; var rb = 0L
        var first = 0.0; var last = 0.0; var started = false
        var pending = 0; var lastSent = 0.0; var answered = 0
        val rtts = ArrayList<Double>()
        var lastRecv = -1.0; var maxGap = 0.0
        val gaps = ArrayList<Double>()
        var stalls = 0; var stallTh = 3.0
        var syn = 0; var synack = 0; var rst = 0
        var payload: ByteArray? = null
    }

    private fun f1(d: Double) = String.format(Locale.US, "%.1f", d)

    fun findLocal(pk: List<Pkt>): String? {
        val cnt = HashMap<String, Int>()
        for (p in pk) {
            if (p.proto == 1) continue
            cnt[p.src] = (cnt[p.src] ?: 0) + 1
            cnt[p.dst] = (cnt[p.dst] ?: 0) + 1
        }
        return cnt.maxByOrNull { it.value }?.key
    }

    // pk must be sorted by time
    fun flows(pk: List<Pkt>, local: String): List<Acc> {
        val map = LinkedHashMap<String, Acc>()
        for (p in pk) {
            if (p.proto == 1) continue
            val out = p.src == local
            if (!out && p.dst != local) continue
            val rip = if (out) p.dst else p.src
            val rp = if (out) p.dp else p.sp
            if (isPrivate(rip)) continue
            val a = map.getOrPut("${p.proto}|$rip|$rp") { Acc(p.proto, rip, rp) }
            if (!a.started) { a.first = p.t; a.started = true }
            a.last = p.t
            if (out) {
                a.sent++; a.sb += p.len
                a.pending++; a.lastSent = p.t
                if (p.proto == 17 && a.payload == null && p.payload.isNotEmpty()) a.payload = p.payload
                if (p.proto == 6 && (p.flags and 0x12) == 0x02) a.syn++
            } else {
                a.recv++; a.rb += p.len
                if (a.pending > 0 && p.t - a.lastSent <= 5.0) {
                    a.rtts.add((p.t - a.lastSent) * 1000)
                    a.answered += a.pending
                    a.pending = 0
                }
                if (a.lastRecv >= 0) {
                    val g = p.t - a.lastRecv
                    a.gaps.add(g)
                    if (g > a.maxGap) a.maxGap = g
                }
                a.lastRecv = p.t
                if (p.proto == 6) {
                    if ((p.flags and 0x12) == 0x12) a.synack++
                    if ((p.flags and 0x04) != 0) a.rst++
                }
            }
        }
        // a gap counts as a stall only if it is large compared with the flow's own rhythm
        for (a in map.values) {
            if (a.gaps.isEmpty()) continue
            val sg = a.gaps.sorted()
            val med = sg[sg.size / 2]
            a.stallTh = max(3.0, 5 * med)
            a.stalls = a.gaps.count { it > a.stallTh }
        }
        return map.values.toList()
    }

            fun analyze(all: List<Pkt>): List<Row> {
        val pk = all.sortedBy { it.t }
        val local = findLocal(pk) ?: return emptyList()
        val accs = flows(pk, local)
        val rows = ArrayList<Row>()
        val dur = pk.last().t - pk.first().t
        rows.add(Row("CAPTURE", "INFO",
            "local host $local   ${pk.size} packets   ${f1(dur)} s   ${accs.size} remote endpoints (top 40 shown below)",
            detailFa = "میزبان محلی ${local}، تعداد ${pk.size} بسته، مدت ${f1(dur)} ثانیه، ${accs.size} مقصد راه دور (۴۰ مورد پرترافیک در ادامه)."))
        for (a in accs.sortedByDescending { it.sent + it.recv }.take(40)) {
            val verdict = when {
                a.proto == 6 && a.syn > 0 && a.synack == 0 -> "SYN_NO_REPLY"
                a.sent == 0 -> "INBOUND_ONLY"
                a.recv == 0 -> "NO_REPLY"
                a.proto == 17 && a.lastSent - a.lastRecv > 5.0 -> "REPLIES_STOPPED"
                a.proto == 17 && a.stalls > 0 -> "STALLS"
                a.sent + a.recv < 4 -> "FEW_PACKETS"
                else -> "OK"
            }
            val sorted = a.rtts.sorted()
            val med = if (sorted.isEmpty()) 0.0 else sorted[sorted.size / 2]
            var jit = 0.0
            if (a.rtts.size > 1) jit = (1 until a.rtts.size).map { abs(a.rtts[it] - a.rtts[it - 1]) }.average()
            val noReply = if (a.sent > 0) max(0, a.sent - a.answered) * 100.0 / a.sent else 0.0
            val name = if (a.proto == 17) "UDP" else "TCP"
            var detail = "sent ${a.sent} (${a.sb} B)  recv ${a.recv} (${a.rb} B)  ${f1(a.last - a.first)} s" +
                "\nno-reply ${f1(noReply)}%  stalls ${a.stalls} (gap > ${f1(a.stallTh)} s)  max gap ${f1(a.maxGap)} s"
            if (a.proto == 6) detail += "\nsyn ${a.syn}  synack ${a.synack}  rst ${a.rst}"
            detail += "\n(avg = median RTT estimate; loss = no-reply rate)  Tap to load into $name test card"
            var fa = "${Fa.verdict(verdict)}\n" +
                "ارسال ${a.sent} بسته (${a.sb} بایت)، دریافت ${a.recv} بسته (${a.rb} بایت)، مدت ${f1(a.last - a.first)} ثانیه\n" +
                "نرخ بی‌پاسخی ${f1(noReply)}٪، وقفه‌ها ${a.stalls} (بیش از ${f1(a.stallTh)} ثانیه)، بیشترین فاصله ${f1(a.maxGap)} ثانیه"
            if (a.proto == 6) fa += "\nتعداد SYN ${a.syn}، SYN-ACK ${a.synack}، RST ${a.rst}"
            fa += "\n(میانگین = میانه‌ی RTT تخمینی؛ loss = نرخ بی‌پاسخی) برای بارگذاری در کارت تست ${name} لمس کنید."
            val hex = a.payload?.joinToString("") { "%02x".format(it.toInt() and 255) } ?: ""
            rows.add(Row("$name ${a.ip}:${a.port}", verdict, detail, noReply,
                sorted.firstOrNull() ?: 0.0, med, sorted.lastOrNull() ?: 0.0, jit, sorted.isNotEmpty(),
                a.ip, a.port, name, hex, fa))
        }
        return rows
    }
