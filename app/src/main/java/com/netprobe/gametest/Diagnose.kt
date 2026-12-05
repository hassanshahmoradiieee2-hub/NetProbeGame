
package com.netprobe.gametest

import java.util.Locale
import kotlin.math.abs

object Diagnose {
    private class F(
        val sev: Int, val code: String, val key: String, var t: Double, var n: Int,
        val text: String, val where: String, val fa: String, val faWhere: String,
        val tgtIp: String, val tgtPort: Int, val proto: String, val tgtHost: String
    )

    private class Q(val t: Double, val name: String, var answered: Boolean = false)

    private class Conn(val ip: String, val port: Int, val first: Double) {
        var syn = 0; var synack = 0; var rstIn = 0
        var synT = -1.0; var synackT = -1.0; var synackTtl = 0
        var hasCH = false; var chT = 0.0; var sni: String? = null
        var serverHello = false; var alertIn = false
        var rstT = -1.0; var rstTtl = 0; var finT = -1.0
        var rxData = 0; var data = 0; var retr = 0
        val seqs = HashSet<Long>()
    }

    private fun f1(d: Double) = String.format(Locale.US, "%.1f", d)
    private fun ms(sec: Double) = f1(sec * 1000)
    private fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 255) shl 8) or (b[o + 1].toInt() and 255)

    private fun readName(b: ByteArray, start: Int): Pair<String, Int>? {
        var i = start
        var end = -1
        var hops = 0
        val sb = StringBuilder()
        while (i < b.size) {
            val l = b[i].toInt() and 255
            if (l == 0) {
                if (end < 0) end = i + 1
                return Pair(sb.toString(), end)
            }
            if ((l and 0xC0) == 0xC0) {
                if (i + 1 >= b.size || hops++ > 8) return null
                if (end < 0) end = i + 2
                i = ((l and 0x3F) shl 8) or (b[i + 1].toInt() and 255)
                continue
            }
            if (i + 1 + l > b.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(b, i + 1, l, Charsets.US_ASCII))
            i += 1 + l
        }
        return null
    }

    private fun parseSni(p: ByteArray): String? {
        try {
            var i = 5 + 4 + 2 + 32
            i += 1 + (p[i].toInt() and 255)
            val cs = u16(p, i); i += 2 + cs
            i += 1 + (p[i].toInt() and 255)
            val el = u16(p, i); i += 2
            val end = minOf(i + el, p.size)
            while (i + 4 <= end) {
                val t = u16(p, i)
                val l = u16(p, i + 2)
                i += 4
                if (t == 0 && i + 5 <= p.size) {
                    val nl = u16(p, i + 3)
                    return String(p, i + 5, minOf(nl, p.size - i - 5), Charsets.US_ASCII)
                }
                i += l
            }
        } catch (e: Exception) {
        }
        return null
    }

    private fun cause(f: F): String = when (f.code) {
        "DNS_BLOCK_PAGE" -> "DNS-level filtering: the resolver returned a block-page address for ${f.key}."
        "DNS_NO_RESPONSE" -> "The DNS resolver does not answer for ${f.key}, so the app cannot even find the server."
        "TLS_RESET_INJECTED", "TLS_FIN_INJECTED" ->
            "${f.key} is cut by a filtering device on the path: a forged RST/FIN arrives right after the TLS ClientHello (SNI-based DPI)."
        "TLS_CLIENTHELLO_BLACKHOLED" ->
            "The TLS handshake to ${f.key} is blackholed after the ClientHello (DPI drop or heavy loss)."
        "SERVER_CLOSED_AFTER_CLIENTHELLO", "TLS_RESET_BY_SERVER", "TLS_ALERT" ->
            "${f.key} rejects the handshake itself. Timing says the far end did it, so this looks like a server-side issue, not network filtering."
        "TCP_SYN_NO_REPLY" -> "${f.key} never answers the SYN: the IP/port is blocked or packets vanish on the path."
        "TCP_REFUSED_OR_RST" -> "${f.key} answers the SYN with RST: port closed there, or an RST injected by a filter."
        "ICMP_ADMIN_PROHIBITED" -> "A router/firewall explicitly rejects traffic to ${f.key}."
        "ICMP_UNREACHABLE" -> "The network reports ${f.key} as unreachable (routing or upstream filtering)."
        "TCP_RETRANSMISSIONS" -> "Packet loss on the path to ${f.key}: many TCP retransmissions."
        "UDP_REPLIES_STOPPED" -> "${f.key} stopped answering in the middle of the UDP session."
        "UDP_NO_REPLY" -> "Nothing comes back from ${f.key} over UDP."
        "UDP_STALLS" -> "Long silent gaps in the UDP flow to ${f.key}: packets delayed or lost."
        else -> if (f.code.startsWith("DNS_")) "DNS problem for ${f.key}: ${f.code.removePrefix("DNS_")}." else "See details."
    }

    private fun causeFa(f: F): String = when (f.code) {
        "DNS_BLOCK_PAGE" -> "فیلترینگ در سطح DNS: resolver برای ${f.key} آدرس صفحه‌ی مسدودسازی برگرداند."
        "DNS_NO_RESPONSE" -> "DNS resolver برای ${f.key} جواب نمی‌دهد؛ برنامه اصلاً سرور را پیدا نمی‌کند."
        "TLS_RESET_INJECTED", "TLS_FIN_INJECTED" ->
            "ارتباط با ${f.key} توسط یک دستگاه فیلترینگ روی مسیر قطع می‌شود: درست بعد از ClientHello یک RST یا FIN جعلی می‌رسد (فیلترینگ DPI بر پایه‌ی SNI)."
        "TLS_CLIENTHELLO_BLACKHOLED" ->
            "هندشیک TLS به ${f.key} بعد از ClientHello بی‌جواب می‌ماند (drop توسط DPI یا از دست رفتن شدید بسته)."
        "SERVER_CLOSED_AFTER_CLIENTHELLO", "TLS_RESET_BY_SERVER", "TLS_ALERT" ->
            "${f.key} خودش هندشیک را رد می‌کند. زمان‌بندی نشان می‌دهد کار طرف مقابل است؛ یعنی مشکل سمت سرور است، نه فیلترینگ شبکه."
        "TCP_SYN_NO_REPLY" -> "${f.key} به SYN جواب نمی‌دهد: IP یا پورت مسدود است یا بسته‌ها روی مسیر گم می‌شوند."
        "TCP_REFUSED_OR_RST" -> "${f.key} به SYN با RST جواب می‌دهد: پورت آن‌جا بسته است یا یک فیلتر RST جعلی فرستاده."
        "ICMP_ADMIN_PROHIBITED" -> "یک روتر یا فایروال به‌صراحت ترافیک به ${f.key} را رد می‌کند."
        "ICMP_UNREACHABLE" -> "شبکه اعلام می‌کند ${f.key} در دسترس نیست (مسیریابی یا فیلتر بالادستی)."
        "TCP_RETRANSMISSIONS" -> "از دست رفتن بسته در مسیر تا ${f.key}: بازارسال‌های TCP زیاد است."
        "UDP_REPLIES_STOPPED" -> "${f.key} وسط نشست UDP دیگر جواب نمی‌دهد."
        "UDP_NO_REPLY" -> "از ${f.key} هیچ چیزی روی UDP برنمی‌گردد."
        "UDP_STALLS" -> "در جریان UDP به ${f.key} وقفه‌های طولانی بی‌پاسخ هست: تأخیر یا از دست رفتن بسته."
        else -> if (f.code.startsWith("DNS_")) "مشکل DNS برای ${f.key}: ${f.code.removePrefix("DNS_")}." else "جزئیات را ببینید."
    }

    private fun advice(code: String): String = when (code) {
        "TLS_RESET_INJECTED", "TLS_FIN_INJECTED" ->
            "Run the SNI test card for this domain (real SNI vs neutral SNI) and from another ISP link. If only the real SNI is reset, it is SNI filtering."
        "TLS_CLIENTHELLO_BLACKHOLED" ->
            "Run the SNI test card for this domain, then MTR/traceroute to the IP to see where packets vanish."
        "SERVER_CLOSED_AFTER_CLIENTHELLO", "TLS_RESET_BY_SERVER", "TLS_ALERT" ->
            "Check the server/app side (client certificate, protocol, ACL). Test the same endpoint from a different network to confirm."
        "TCP_SYN_NO_REPLY", "TCP_REFUSED_OR_RST" ->
            "Run traceroute/MTR to the IP and try another port or ISP link to see where it stops."
        "TCP_RETRANSMISSIONS" -> "Run MTR to the IP to find the lossy hop."
        "ICMP_ADMIN_PROHIBITED", "ICMP_UNREACHABLE" -> "Inspect the ACL/firewall/routing on the device that sent the ICMP."
        "UDP_REPLIES_STOPPED", "UDP_NO_REPLY", "UDP_STALLS" ->
            "Repeat the capture and compare; run the UDP test with the captured payload; look for UDP throttling or NAT timeouts."
        else -> if (code.startsWith("DNS_")) "Query the same name through other resolvers and compare the answers." else ""
    }

    private fun adviceFa(code: String): String = when (code) {
        "TLS_RESET_INJECTED", "TLS_FIN_INJECTED" ->
            "تست SNI را برای همین دامنه (SNI واقعی در مقابل SNI خنثی) و از یک لینک ISP دیگر اجرا کنید. اگر فقط با SNI واقعی قطع شد، فیلترینگ SNI است."
        "TLS_CLIENTHELLO_BLACKHOLED" ->
            "تست SNI را برای همین دامنه اجرا کنید، سپس MTR یا traceroute به IP بگیرید تا ببینید بسته‌ها کجا گم می‌شوند."
        "SERVER_CLOSED_AFTER_CLIENTHELLO", "TLS_RESET_BY_SERVER", "TLS_ALERT" ->
            "سمت سرور یا برنامه را بررسی کنید (گواهی کلاینت، پروتکل، ACL). همان مقصد را از شبکه‌ی دیگری تست کنید تا تأیید شود."
        "TCP_SYN_NO_REPLY", "TCP_REFUSED_OR_RST" ->
            "به IP مقصد traceroute یا MTR بگیرید و پورت یا لینک ISP دیگری را امتحان کنید تا معلوم شود کجا قطع می‌شود."
        "TCP_RETRANSMISSIONS" -> "به IP مقصد MTR بگیرید تا hop پرتلفات پیدا شود."
        "ICMP_ADMIN_PROHIBITED", "ICMP_UNREACHABLE" -> "ACL، فایروال و مسیریابی دستگاهی که ICMP فرستاده را بررسی کنید."
        "UDP_REPLIES_STOPPED", "UDP_NO_REPLY", "UDP_STALLS" ->
            "ضبط را تکرار و مقایسه کنید؛ تست UDP را با payload ضبط‌شده اجرا کنید؛ دنبال throttle یا انقضای NAT برای UDP باشید."
        else -> if (code.startsWith("DNS_")) "همین نام را از resolverهای دیگر هم بپرسید و پاسخ‌ها را مقایسه کنید." else ""
    }

    fun run(all: List<Pkt>): List<Row> {
        val pk = all.sortedBy { it.t }
        val local = Pcap.findLocal(pk) ?: return emptyList()
        val t0 = pk.first().t
        val tEnd = pk.last().t
        val found = LinkedHashMap<String, F>()
        val ipName = HashMap<String, String>()
        var currentTargetIp = ""
        var currentTargetPort = 0
        var currentTargetProto = ""
        var currentTargetHost = ""
        val targetByKey = HashMap<String, Triple<String, Int, String>>()

        fun add(sev: Int, code: String, key: String, t: Double, text: String, where: String, fa: String, faWhere: String) {
            val k = "$code|$key|$currentTargetIp|$currentTargetPort|$currentTargetProto"
            val f = found[k]
            if (f == null) {
                found[k] = F(sev, code, key, t, 1, text, where, fa, faWhere,
                    currentTargetIp, currentTargetPort, currentTargetProto, currentTargetHost)
            } else f.n++
        }
        fun rel(t: Double) = f1(t - t0) + " s"
        fun relFa(t: Double) = f1(t - t0) + " ثانیه"

        val ttls = HashSet<Int>()
        for (p in pk) if ((p.proto == 6 || p.proto == 17) && p.dst == local && p.ttl > 0) ttls.add(p.ttl)
        val ttlUseful = ttls.size > 1

        // ---- DNS ----
        val queries = HashMap<Int, ArrayList<Q>>()
        val allQ = ArrayList<Q>()
        for (p in pk) {
            if (p.proto != 17 || p.payload.size < 12) continue
            val pl = p.payload
            val flags = u16(pl, 2)
            if (p.src == local && p.dp == 53 && (flags and 0x8000) == 0 && u16(pl, 4) >= 1) {
                val rn = readName(pl, 12) ?: continue
                val q = Q(p.t, rn.first)
                queries.getOrPut(u16(pl, 0)) { ArrayList() }.add(q)
                allQ.add(q)
            } else if (p.dst == local && p.sp == 53 && (flags and 0x8000) != 0) {
                val q = queries[u16(pl, 0)]?.lastOrNull { !it.answered && it.t <= p.t }
                q?.answered = true
                val name = q?.name ?: "?"
                val rcode = flags and 15
                if (rcode != 0) {
                    val rn = when (rcode) {
                        1 -> "FORMERR"; 2 -> "SERVFAIL"; 3 -> "NXDOMAIN"; 5 -> "REFUSED"
                        else -> "RCODE$rcode"
                    }
                    val note = if (rcode == 3) "the name does not exist for this resolver (may be genuine, or filtering)" else "the resolver failed the lookup"
                    val noteFa = if (rcode == 3) "این نام برای resolver شما وجود ندارد (ممکن است واقعاً وجود نداشته باشد یا فیلتر شده باشد)" else "resolver جستجو را ناموفق اعلام کرد"
                    add(if (rcode == 3) 1 else 2, "DNS_$rn", name, p.t,
                        "DNS lookup for $name returned $rn: $note.", "your DNS resolver",
                        "پاسخ DNS برای ${name} برابر ${rn} بود: ${noteFa}.", "DNS resolver شما")
                    continue
                }
                val qn = readName(pl, 12) ?: continue
                var pos = qn.second + 4
                val an = u16(pl, 6)
                for (i in 0 until an) {
                    val nm = readName(pl, pos) ?: break
                    pos = nm.second
                    if (pos + 10 > pl.size) break
                    val type = u16(pl, pos)
                    val rdlen = u16(pl, pos + 8)
                    val rd = pos + 10
                    if (rd + rdlen > pl.size) break
                    if (type == 1 && rdlen == 4) {
                        val ip = "${pl[rd].toInt() and 255}.${pl[rd + 1].toInt() and 255}.${pl[rd + 2].toInt() and 255}.${pl[rd + 3].toInt() and 255}"
                        if (name != "?") ipName[ip] = name
                        if (ip.startsWith("10.10.34.")) {
                            add(3, "DNS_BLOCK_PAGE", name, p.t,
                                "$name resolved to $ip, the known filtering block-page range.",
                                "your DNS resolver, or a filter that rewrites DNS answers",
                                "دامنه‌ی ${name} به ${ip} ترجمه شد که بازه‌ی شناخته‌شده‌ی صفحه‌ی مسدودسازی (فیلترینگ) است.",
                                "DNS resolver شما، یا دستگاهی که پاسخ DNS را دستکاری می‌کند")
                        } else if (Pcap.isPrivate(ip)) {
                            add(3, "DNS_PRIVATE_ANSWER", name, p.t,
                                "$name resolved to private/reserved address $ip.",
                                "your DNS resolver (interference) or a genuine local name",
                                "دامنه‌ی ${name} به آدرس خصوصی یا رزروشده‌ی ${ip} ترجمه شد.",
                                "DNS resolver شما (دستکاری) یا یک نام محلی واقعی")
                        }
                    }
                    pos = rd + rdlen
                }
            }
        }
        for ((name, qs) in allQ.groupBy { it.name }) {
            if (qs.none { it.answered } && tEnd - qs.last().t > 5.0) {
                add(3, "DNS_NO_RESPONSE", name, qs.first().t,
                    "DNS lookup for $name was sent ${qs.size} time(s) and never answered.",
                    "between you and your DNS resolver",
                    "درخواست DNS برای ${name} تعداد ${qs.size} بار فرستاده شد و هرگز جواب نگرفت.",
                    "بین شما و DNS resolver")
            }
        }

        // ---- TCP / TLS ----
        val conns = LinkedHashMap<String, Conn>()
        for (p in pk) {
            if (p.proto != 6) continue
            val out = p.src == local
            if (!out && p.dst != local) continue
            val rip = if (out) p.dst else p.src
            val rp = if (out) p.dp else p.sp
            val lp = if (out) p.sp else p.dp
            if (Pcap.isPrivate(rip)) continue
            val c = conns.getOrPut("$rip|$rp|$lp") { Conn(rip, rp, p.t) }
            val pl = p.payload
            if (out) {
                if ((p.flags and 0x12) == 0x02) { c.syn++; if (c.synT < 0) c.synT = p.t }
                if (p.len > 0) {
                    c.data++
                    if (!c.seqs.add(p.seq)) c.retr++
                }
                if (!c.hasCH && pl.size >= 6 && pl[0] == 0x16.toByte() && pl[5] == 1.toByte()) {
                    c.hasCH = true; c.chT = p.t; c.sni = parseSni(pl)
                }
            } else {
                if ((p.flags and 0x12) == 0x12) {
                    c.synack++
                    if (c.synackT < 0) { c.synackT = p.t; c.synackTtl = p.ttl }
                }
                if ((p.flags and 0x04) != 0) {
                    c.rstIn++
                    if (c.hasCH && !c.serverHello && c.rstT < 0) { c.rstT = p.t; c.rstTtl = p.ttl }
                }
                if ((p.flags and 0x01) != 0 && c.hasCH && !c.serverHello && c.finT < 0) c.finT = p.t
                if (p.len > 0) {
                    c.rxData++
                    if (pl.size >= 6 && pl[0] == 0x16.toByte() && pl[5] == 2.toByte()) c.serverHello = true
                    if (pl.isNotEmpty() && pl[0] == 0x15.toByte()) c.alertIn = true
                }
            }
        }

        val attempts = HashMap<String, Int>()
        val working = HashMap<String, Int>()
        val retrAgg = HashMap<String, IntArray>()
        for (c in conns.values) {
            val nm = c.sni ?: ipName[c.ip] ?: c.ip
            val key = "$nm:${c.port}"
            currentTargetIp = c.ip
            currentTargetPort = c.port
            currentTargetProto = if (c.hasCH) "TLS" else "TCP"
            currentTargetHost = c.sni ?: ipName[c.ip].orEmpty()
            targetByKey.putIfAbsent(key, Triple(c.ip, c.port, currentTargetProto))
            val rtt = if (c.synT >= 0 && c.synackT >= c.synT) c.synackT - c.synT else -1.0
            if (c.hasCH) attempts[key] = (attempts[key] ?: 0) + 1
            if (c.hasCH && c.serverHello) working[key] = (working[key] ?: 0) + 1

            if (c.syn > 0 && c.synack == 0) {
                if (c.rstIn > 0) {
                    add(3, "TCP_REFUSED_OR_RST", key, c.first,
                        "SYN to $key got an RST instead of SYN-ACK.",
                        "the far end, or a device that forges the RST",
                        "در پاسخ به SYN برای ${key} به‌جای SYN-ACK پیام RST آمد.",
                        "سرور مقصد یا دستگاهی که RST جعلی می‌فرستد")
                } else {
                    add(3, "TCP_SYN_NO_REPLY", key, c.first,
                        "SYN to $key (${c.ip}) was sent ${c.syn} time(s) and never got a SYN-ACK.",
                        "unknown hop: packets vanish somewhere between you and ${c.ip}",
                        "SYN به ${key} (${c.ip}) تعداد ${c.syn} بار فرستاده شد و هرگز SYN-ACK برنگشت.",
                        "نقطه‌ی نامشخص: بسته‌ها جایی بین شما و ${c.ip} گم می‌شوند")
                }
            }

            if (c.hasCH && !c.serverHello && (c.synack > 0 || c.syn == 0)) {
                val sn = c.sni ?: "?"
                if (c.rstT >= 0) {
                    val d = c.rstT - c.chT
                    val fast = rtt > 0 && d < rtt * 0.7
                    val ttlOff = ttlUseful && c.synackTtl > 0 && abs(c.rstTtl - c.synackTtl) >= 2
                    if (fast || ttlOff) {
                        val ev = StringBuilder("The RST arrived ${ms(d)} ms after the ClientHello (SNI=$sn)")
                        val evFa = StringBuilder("اتصال TCP برقرار شد و ClientHello (با SNI=${sn}) فرستاده شد، ولی قبل از هر ServerHello یک RST جعلی اتصال را قطع کرد. RST فقط ${ms(d)} میلی‌ثانیه بعد از ClientHello رسید")
                        if (rtt > 0) {
                            ev.append(", but the real round trip to the server is ${ms(rtt)} ms, so the server cannot have sent it")
                            evFa.append("، در حالی که زمان رفت‌وبرگشت واقعی تا سرور ${ms(rtt)} میلی‌ثانیه است؛ پس خود سرور نمی‌تواند آن را فرستاده باشد")
                        }
                        if (ttlOff) {
                            ev.append("; its TTL ${c.rstTtl} differs from the server's SYN-ACK TTL ${c.synackTtl}")
                            evFa.append("؛ TTL آن (${c.rstTtl}) با TTL پیام SYN-ACK سرور (${c.synackTtl}) فرق دارد")
                        }
                        ev.append(".")
                        evFa.append(".")
                        val where: String
                        val whereFa: String
                        if (fast) {
                            val pct = (d / rtt * 100).toInt().coerceIn(1, 100)
                            where = "a filtering device on the path, about $pct% of the way from you to the server (roughly ${ms(d / 2)} ms away one way)"
                            whereFa = "یک دستگاه فیلترینگ روی مسیر، تقریباً ${pct}٪ از مسیر شما تا سرور (حدود ${ms(d / 2)} میلی‌ثانیه از شما فاصله)"
                        } else {
                            where = "a filtering device on the path (TTL mismatch)"
                            whereFa = "یک دستگاه فیلترینگ روی مسیر (اختلاف TTL)"
                        }
                        add(3, "TLS_RESET_INJECTED", key, c.chT, ev.toString(), where, evFa.toString(), whereFa)
                    } else {
                        add(2, "TLS_RESET_BY_SERVER", key, c.chT,
                            "RST ${ms(d)} ms after the ClientHello (SNI=$sn), about the server's real round trip" +
                                (if (rtt > 0) " (${ms(rtt)} ms)" else "") + ".",
                            "the far end (server side)",
                            "RST بعد از ${ms(d)} میلی‌ثانیه از ClientHello (SNI=${sn}) رسید که با زمان رفت‌وبرگشت واقعی سرور سازگار است" +
                                (if (rtt > 0) " (${ms(rtt)} میلی‌ثانیه)" else "") + ".",
                            "سمت سرور (مقصد)")
                    }
                } else if (c.finT >= 0) {
                    val d = c.finT - c.chT
                    val fast = rtt > 0 && d < rtt * 0.7
                    if (fast) {
                        val pct = (d / rtt * 100).toInt().coerceIn(1, 100)
                        add(3, "TLS_FIN_INJECTED", key, c.chT,
                            "A FIN arrived ${ms(d)} ms after the ClientHello (SNI=$sn), faster than the real round trip (${ms(rtt)} ms).",
                            "a filtering device on the path, about $pct% of the way to the server",
                            "یک FIN بعد از ${ms(d)} میلی‌ثانیه از ClientHello (SNI=${sn}) رسید، سریع‌تر از زمان رفت‌وبرگشت واقعی (${ms(rtt)} میلی‌ثانیه).",
                            "یک دستگاه فیلترینگ روی مسیر، تقریباً ${pct}٪ از مسیر تا سرور")
                    } else {
                        add(2, "SERVER_CLOSED_AFTER_CLIENTHELLO", key, c.chT,
                            "The far end closed the connection (FIN) ${ms(d)} ms after the ClientHello (SNI=$sn)" +
                                (if (rtt > 0) ", about one full round trip (${ms(rtt)} ms)" else "") +
                                ", with no ServerHello. Timing matches a real server answering.",
                            "the far end (server side)",
                            "طرف مقابل ${ms(d)} میلی‌ثانیه بعد از ClientHello (SNI=${sn}) اتصال را با FIN بست" +
                                (if (rtt > 0) "، تقریباً یک رفت‌وبرگشت کامل (${ms(rtt)} میلی‌ثانیه)" else "") +
                                " و هیچ ServerHello نداد. زمان‌بندی با پاسخ یک سرور واقعی می‌خواند.",
                            "سمت سرور (مقصد)")
                    }
                } else if (c.alertIn) {
                    add(2, "TLS_ALERT", key, c.chT,
                        "The server answered the ClientHello (SNI=$sn) with a TLS alert.",
                        "the far end (server side)",
                        "سرور به ClientHello (SNI=${sn}) با یک TLS Alert جواب داد.",
                        "سمت سرور (مقصد)")
                } else if (c.rxData == 0) {
                    add(3, "TLS_CLIENTHELLO_BLACKHOLED", key, c.chT,
                        "The ClientHello (SNI=$sn) got no handshake reply, no RST and no FIN.",
                        "unknown hop: packets vanish somewhere on the path (DPI drop or loss)",
                        "ClientHello (SNI=${sn}) هیچ پاسخی نگرفت؛ نه RST، نه FIN و نه ServerHello.",
                        "نقطه‌ی نامشخص: بسته‌ها جایی روی مسیر گم می‌شوند (drop توسط DPI یا از دست رفتن بسته)")
                }
            }
            val agg = retrAgg.getOrPut(key) { IntArray(2) }
            agg[0] += c.data
            agg[1] += c.retr
        }
        for ((k, v) in retrAgg) {
            val target = targetByKey[k]
            currentTargetIp = target?.first.orEmpty()
            currentTargetPort = target?.second ?: 0
            currentTargetProto = "TCP"
            currentTargetHost = ipName[currentTargetIp].orEmpty()
            if (v[0] >= 20 && v[1] * 100.0 / v[0] >= 5.0) {
                val pct = f1(v[1] * 100.0 / v[0])
                add(2, "TCP_RETRANSMISSIONS", k, t0,
                    "${v[1]} of ${v[0]} data packets to $k were retransmissions (${pct}%).",
                    "somewhere on the path to $k",
                    "${v[1]} از ${v[0]} بسته‌ی داده به ${k} دوباره ارسال شد (${pct}٪).",
                    "جایی روی مسیر تا ${k}")
            }
        }

        // ICMP errors do not yet decode the quoted inner IP/TCP/UDP header.
        // Clear the previous flow context so an ICMP row cannot inherit
        // an unrelated TCP/TLS destination and become incorrectly clickable.
        currentTargetIp = ""
        currentTargetPort = 0
        currentTargetProto = ""
        currentTargetHost = ""

        // ---- ICMP ----
        for (p in pk) {
            if (p.proto != 1) continue
            val key = "${p.dst}:${p.dp}"
            val nm = ipName[p.dst]?.let { "$it ($key)" } ?: key
            when (p.sp) {
                9, 10, 13 -> add(3, "ICMP_ADMIN_PROHIBITED", nm, p.t,
                    "The router ${p.src} says traffic to $nm is administratively prohibited (code ${p.sp}).",
                    "the router ${p.src} itself",
                    "روتر ${p.src} اعلام کرد ترافیک به ${nm} «ممنوع شده» است (کد ${p.sp}).",
                    "خود روتر ${p.src}")
                0, 1 -> add(2, "ICMP_UNREACHABLE", nm, p.t,
                    "${p.src} reports $nm as unreachable (code ${p.sp}).", "the router ${p.src}",
                    "${p.src} اعلام کرد ${nm} در دسترس نیست (کد ${p.sp}).", "روتر ${p.src}")
            }
        }

        // ---- UDP flows ----
        for (a in Pcap.flows(pk, local)) {
            if (a.proto != 17 || a.sent < 5) continue
            currentTargetIp = a.ip
            currentTargetPort = a.port
            currentTargetProto = "UDP"
            currentTargetHost = ipName[a.ip].orEmpty()
            val key = "${a.ip}:${a.port}"
            val nm = ipName[a.ip]?.let { "$it ($key)" } ?: key
            if (a.recv == 0) {
                add(2, "UDP_NO_REPLY", key, a.first,
                    "$nm: ${a.sent} UDP packets sent, nothing came back.",
                    "the path to ${a.ip}, or the server ignores this traffic",
                    "${nm}: تعداد ${a.sent} بسته‌ی UDP فرستاده شد و هیچ جوابی نیامد.",
                    "مسیر تا ${a.ip}، یا سرور به این ترافیک جواب نمی‌دهد")
            } else if (a.lastSent - a.lastRecv > 5.0) {
                add(3, "UDP_REPLIES_STOPPED", key, a.lastRecv,
                    "$nm: replies stopped at ${rel(a.lastRecv)} while the client kept sending until ${rel(a.lastSent)}.",
                    "the path to ${a.ip}, or the server dropped the session",
                    "${nm}: پاسخ‌ها در ${relFa(a.lastRecv)} متوقف شد، در حالی که کلاینت تا ${relFa(a.lastSent)} به ارسال ادامه داد.",
                    "مسیر تا ${a.ip}، یا سرور نشست را قطع کرد")
            } else if (a.stalls > 0 && a.recv >= 10) {
                add(2, "UDP_STALLS", key, a.first,
                    "$nm: ${a.stalls} silent gap(s) longer than ${f1(a.stallTh)} s (largest ${f1(a.maxGap)} s).",
                    "the path to ${a.ip}: packets delayed or lost",
                    "${nm}: تعداد ${a.stalls} وقفه‌ی بی‌پاسخ طولانی‌تر از ${f1(a.stallTh)} ثانیه (بزرگ‌ترین ${f1(a.maxGap)} ثانیه).",
                    "مسیر تا ${a.ip}: تأخیر یا از دست رفتن بسته")
            }
        }

        // ---- report rows ----
        val sorted = found.values.sortedWith(compareByDescending<F> { it.sev }.thenByDescending { it.n })
        val rows = ArrayList<Row>()
        val top = sorted.firstOrNull()
        val problems = sorted.count { it.sev >= 2 }
        val minor = sorted.size - problems
        if (top == null) {
            rows.add(Row("VERDICT", "ALL_OK",
                "No failure pattern found in DNS, TCP, TLS, ICMP or UDP. If the app still fails, the cause may be server-side, or the capture started after the failure.",
                detailFa = "هیچ الگوی خرابی در DNS، TCP، TLS، ICMP یا UDP پیدا نشد. اگر برنامه هنوز مشکل دارد، علت می‌تواند سمت سرور باشد یا ضبط بعد از شروع خرابی آغاز شده باشد."))
        } else {
            rows.add(Row("VERDICT", if (top.sev >= 2) top.code else "MINOR_ISSUES_ONLY",
                "$problems problem(s), $minor minor note(s).\nMain issue: ${cause(top)}" +
                    (if (top.where.isNotEmpty()) "\nWhere: ${top.where}" else "") +
                    "\n(an evidence-based guess, not proof)",
                detailFa = "${problems} مشکل، ${minor} نکته‌ی جزئی.\nمشکل اصلی: ${causeFa(top)}" +
                    (if (top.faWhere.isNotEmpty()) "\nمحل مشکل: ${top.faWhere}" else "") +
                    "\n(حدس مبتنی بر شواهد، نه اثبات)"))
        }
        if (!ttlUseful) {
            rows.add(Row("NOTE", "INFO",
                "All inbound packets share one TTL, so the capture was taken inside the phone (e.g. PCAPdroid). Timing evidence is valid, but hop distance from TTL is not available; capture with Wireshark on a PC/router for that.",
                detailFa = "همه‌ی بسته‌های ورودی TTL یکسان دارند؛ یعنی ضبط داخل خود گوشی (مثلاً PCAPdroid) انجام شده. شواهد زمان‌بندی معتبر است ولی فاصله بر حسب hop از روی TTL ممکن نیست؛ برای آن با Wireshark روی PC یا روتر ضبط کنید."))
        }
        for ((i, f) in sorted.take(12).withIndex()) {
            val adv = advice(f.code)
            val advFa = adviceFa(f.code)
            val att = attempts[f.key]
            val attEn = if (att != null) "seen ${f.n}x in $att connection attempts" else "seen ${f.n}x"
            val attFa = if (att != null) "${f.n} بار دیده شد (از ${att} تلاش اتصال)" else "${f.n} بار دیده شد"
            rows.add(Row("${i + 1}. ${f.key}", f.code,
                f.text +
                    (if (f.where.isNotEmpty()) "\nWhere: ${f.where}" else "") +
                    (if (adv.isNotEmpty()) "\nCheck: $adv" else "") +
                    "\nfirst at ${rel(f.t)}   $attEn",
                tgtIp = f.tgtIp,
                tgtPort = f.tgtPort,
                proto = f.proto,
                tgtHost = f.tgtHost,
                detailFa = f.fa +
                    (if (f.faWhere.isNotEmpty()) "\nمحل مشکل: ${f.faWhere}" else "") +
                    (if (advFa.isNotEmpty()) "\nبررسی: ${advFa}" else "") +
                    "\nاولین بار در ${relFa(f.t)}؛ ${attFa}"))
        }
        if (working.isNotEmpty()) {
            val list = working.entries.sortedByDescending { it.value }.take(12)
                .joinToString(", ") { "${it.key} x${it.value}" }
            rows.add(Row("WORKING", "WORKING",
                "TLS handshakes that completed: $list",
                detailFa = "هندشیک‌های TLS که کامل شدند: $list"))
        }
        return rows
    }
}
