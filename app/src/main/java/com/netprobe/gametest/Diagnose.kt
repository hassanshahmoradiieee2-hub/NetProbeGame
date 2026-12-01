package com.netprobe.gametest

import java.util.Locale

object Diagnose {
    private class F(val sev: Int, val code: String, val key: String, var t: Double, var n: Int, val text: String)
    private class Q(val t: Double, val name: String, var answered: Boolean = false)
    private class Conn(val ip: String, val port: Int, val first: Double) {
        var syn = 0; var synack = 0; var rstIn = 0
        var hasCH = false; var chT = 0.0; var sni: String? = null
        var serverHello = false; var alertIn = false; var rstAfterCH = false
        var rxData = 0; var data = 0; var retr = 0
        val seqs = HashSet<Long>()
    }

    private fun f1(d: Double) = String.format(Locale.US, "%.1f", d)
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

    private fun cause(f: F): String = when {
        f.code == "DNS_BLOCK_PAGE" -> "DNS-level filtering: the resolver returned a block-page address for ${f.key}. Compare with another DNS server."
        f.code == "DNS_NO_RESPONSE" -> "The DNS resolver does not answer for ${f.key} (dropped or down), so the game cannot even find the server."
        f.code.startsWith("DNS_") -> "DNS problem for ${f.key} (${f.code.removePrefix("DNS_")}): the name is not resolved correctly."
        f.code == "TLS_RESET_AFTER_CLIENTHELLO" -> "SNI-based DPI filtering: the connection is reset right after the TLS ClientHello for ${f.key}."
        f.code == "TLS_CLIENTHELLO_NO_REPLY" -> "The TLS handshake to ${f.key} is blackholed after the ClientHello (DPI drop, or severe loss on the path)."
        f.code == "TLS_ALERT" -> "The server ${f.key} rejected the TLS handshake with an alert (SNI, certificate or version problem, or a filter box answering)."
        f.code == "TCP_SYN_NO_REPLY" -> "${f.key} does not answer the SYN: the IP/port is blocked or packets are dropped on the path."
        f.code == "TCP_REFUSED_OR_RST" -> "${f.key} answered the SYN with RST: the port is closed there, or a filter injected an RST."
        f.code == "ICMP_ADMIN_PROHIBITED" -> "A router/firewall explicitly rejects traffic to ${f.key} (administratively prohibited)."
        f.code == "ICMP_UNREACHABLE" -> "The network says ${f.key} is unreachable (routing problem or filtering upstream)."
        f.code == "TCP_RETRANSMISSIONS" -> "Packet loss on the path to ${f.key}: many TCP retransmissions."
        f.code == "UDP_REPLIES_STOPPED" -> "The server ${f.key} stopped answering in the middle of the session (UDP flow cut or throttled, or the session expired)."
        f.code == "UDP_NO_REPLY" -> "Nothing comes back from ${f.key} over UDP (filtered, or it is one-way traffic)."
        else -> "See the findings below."
    }

    fun run(all: List<Pkt>): List<Row> {
        val pk = all.sortedBy { it.t }
        val local = Pcap.findLocal(pk) ?: return emptyList()
        val t0 = pk.first().t
        val tEnd = pk.last().t
        val found = LinkedHashMap<String, F>()
        val ipName = HashMap<String, String>()

        fun add(sev: Int, code: String, key: String, t: Double, text: String) {
            val k = "$code|$key"
            val f = found[k]
            if (f == null) found[k] = F(sev, code, key, t, 1, text) else f.n++
        }
        fun rel(t: Double) = f1(t - t0) + " s"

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
                    add(2, "DNS_$rn", name, p.t, "DNS lookup for $name failed: $rn")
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
                            add(3, "DNS_BLOCK_PAGE", name, p.t, "$name resolved to $ip, the known filtering block-page range")
                        } else if (Pcap.isPrivate(ip)) {
                            add(3, "DNS_PRIVATE_ANSWER", name, p.t, "$name resolved to private/reserved address $ip: DNS interference or a local name")
                        }
                    }
                    pos = rd + rdlen
                }
            }
        }
        for ((name, qs) in allQ.groupBy { it.name }) {
            if (qs.none { it.answered } && tEnd - qs.last().t > 5.0) {
                add(3, "DNS_NO_RESPONSE", name, qs.first().t,
                    "DNS lookup for $name was sent ${qs.size} time(s) with no answer: the resolver drops it or is unreachable")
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
                if ((p.flags and 0x12) == 0x02) c.syn++
                if (p.len > 0) {
                    c.data++
                    if (!c.seqs.add(p.seq)) c.retr++
                }
                if (!c.hasCH && pl.size >= 6 && pl[0] == 0x16.toByte() && pl[5] == 1.toByte()) {
                    c.hasCH = true; c.chT = p.t; c.sni = parseSni(pl)
                }
            } else {
                if ((p.flags and 0x12) == 0x12) c.synack++
                if ((p.flags and 0x04) != 0) {
                    c.rstIn++
                    if (c.hasCH && !c.serverHello) c.rstAfterCH = true
                }
                if (p.len > 0) {
                    c.rxData++
                    if (pl.size >= 6 && pl[0] == 0x16.toByte() && pl[5] == 2.toByte()) c.serverHello = true
                    if (pl.isNotEmpty() && pl[0] == 0x15.toByte()) c.alertIn = true
                }
            }
        }
        val retrAgg = HashMap<String, IntArray>()
        for (c in conns.values) {
            val nm = c.sni ?: ipName[c.ip] ?: c.ip
            val key = "$nm:${c.port}"
            if (c.syn > 0 && c.synack == 0) {
                if (c.rstIn > 0) {
                    add(3, "TCP_REFUSED_OR_RST", key, c.first, "SYN to $key got an RST instead of SYN-ACK")
                } else {
                    add(3, "TCP_SYN_NO_REPLY", key, c.first, "SYN to $key (${c.ip}) was sent ${c.syn} time(s) and never got a SYN-ACK")
                }
            }
            if (c.hasCH && !c.serverHello && (c.synack > 0 || c.syn == 0)) {
                if (c.rstAfterCH) {
                    add(3, "TLS_RESET_AFTER_CLIENTHELLO", key, c.chT, "TCP connected and the ClientHello (SNI=${c.sni ?: "?"}) was sent, then an RST came before any ServerHello")
                } else if (c.alertIn) {
                    add(2, "TLS_ALERT", key, c.chT, "The server answered the ClientHello (SNI=${c.sni ?: "?"}) with a TLS alert")
                } else if (c.rxData == 0) {
                    add(3, "TLS_CLIENTHELLO_NO_REPLY", key, c.chT, "ClientHello (SNI=${c.sni ?: "?"}) was sent and nothing came back, no ServerHello and no RST")
                }
            }
            val agg = retrAgg.getOrPut(key) { IntArray(2) }
            agg[0] += c.data
            agg[1] += c.retr
        }
        for ((k, v) in retrAgg) {
            if (v[0] >= 20 && v[1] * 100.0 / v[0] >= 5.0) {
                add(2, "TCP_RETRANSMISSIONS", k, t0, "${v[1]} of ${v[0]} data packets to $k were retransmissions (${f1(v[1] * 100.0 / v[0])}%)")
            }
        }

        // ---- ICMP ----
        for (p in pk) {
            if (p.proto != 1) continue
            val key = "${p.dst}:${p.dp}"
            val nm = ipName[p.dst]?.let { "$it ($key)" } ?: key
            when (p.sp) {
                9, 10, 13 -> add(3, "ICMP_ADMIN_PROHIBITED", nm, p.t, "ICMP from ${p.src}: traffic to $nm is administratively prohibited (code ${p.sp})")
                0, 1 -> add(2, "ICMP_UNREACHABLE", nm, p.t, "ICMP from ${p.src}: $nm is unreachable (code ${p.sp})")
                3 -> add(1, "ICMP_PORT_UNREACHABLE", nm, p.t, "ICMP from ${p.src}: UDP/TCP port closed on $nm")
            }
        }

        // ---- UDP flows ----
        for (a in Pcap.flows(pk, local)) {
            if (a.proto != 17 || a.sent < 5) continue
            val key = "${a.ip}:${a.port}"
            val nm = ipName[a.ip]?.let { "$it ($key)" } ?: key
            if (a.recv == 0) {
                add(2, "UDP_NO_REPLY", key, a.first, "$nm: ${a.sent} UDP packets sent, nothing came back")
            } else if (a.lastSent - a.lastRecv > 5.0) {
                add(3, "UDP_REPLIES_STOPPED", key, a.lastRecv,
                    "$nm: replies stopped at ${rel(a.lastRecv)} while the client kept sending until ${rel(a.lastSent)}")
            } else if (a.stalls > 0) {
                add(2, "UDP_STALLS", key, a.first, "$nm: ${a.stalls} stall(s) with no reply for over 3 s (max gap ${f1(a.maxGap)} s)")
            }
        }

        // ---- result rows ----
        val sorted = found.values.sortedWith(compareByDescending<F> { it.sev }.thenByDescending { it.n })
        val rows = ArrayList<Row>()
        val top = sorted.firstOrNull()
        if (top == null) {
            rows.add(Row("DIAGNOSIS", "NO_PROBLEM_FOUND",
                "No DNS/TCP/TLS/ICMP/UDP failure pattern was found. If the game still fails, the cause may be on the server side, or the capture started after the failure."))
        } else {
            rows.add(Row("DIAGNOSIS", top.code,
                "Most likely cause (an evidence-based guess, not proof):\n${cause(top)}\n${sorted.size} finding(s) below, worst first."))
        }
        for ((i, f) in sorted.take(15).withIndex()) {
            rows.add(Row("#${i + 1} ${f.key}", f.code, "${f.text}\nfirst at ${rel(f.t)}   seen ${f.n}x"))
        }
        return rows
    }
}
