package com.netprobe.gametest

import java.net.*
import java.util.Locale
import javax.net.ssl.*
import kotlin.math.abs

data class Row(
    val test: String, val verdict: String, val detail: String,
    val loss: Double = 0.0, val min: Double = 0.0, val avg: Double = 0.0,
    val max: Double = 0.0, val jitter: Double = 0.0, val hasStats: Boolean = false,
    val tgtIp: String = "", val tgtPort: Int = 0, val proto: String = "", val payloadHex: String = "",
    val detailFa: String = ""
)

object Tester {
    private val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
        override fun checkClientTrusted(c: Array<java.security.cert.X509Certificate>?, a: String?) {}
        override fun checkServerTrusted(c: Array<java.security.cert.X509Certificate>?, a: String?) {}
        override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = arrayOf()
    })

    private fun classify(e: Exception): String {
        val m = (e.message ?: "").lowercase()
        return when {
            e is SocketTimeoutException || "timed out" in m -> "TIMEOUT"
            "reset" in m || "broken pipe" in m -> "RESET"
            "refused" in m -> "REFUSED"
            "unreachable" in m -> "UNREACHABLE"
            else -> "ERR"
        }
    }

    fun isIp(h: String) = h.contains(':') || Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+$").matches(h)

    private fun tcp(a: InetAddress, p: Int, to: Int): Pair<Double, String> {
        val s = Socket()
        val t0 = System.nanoTime()
        return try {
            s.connect(InetSocketAddress(a, p), to)
            Pair((System.nanoTime() - t0) / 1e6, "OK")
        } catch (e: Exception) {
            Pair(-1.0, classify(e))
        } finally {
            try { s.close() } catch (_: Exception) {}
        }
    }

    private fun udp(a: InetAddress, p: Int, to: Int, payload: ByteArray): Pair<Double, String> {
        val s = DatagramSocket()
        val t0 = System.nanoTime()
        fun ms() = (System.nanoTime() - t0) / 1e6
        return try {
            s.soTimeout = to
            s.connect(a, p)
            s.send(DatagramPacket(payload, payload.size))
            s.receive(DatagramPacket(ByteArray(2048), 2048))
            Pair(ms(), "REPLY")
        } catch (e: PortUnreachableException) {
            Pair(ms(), "ICMP_UNREACH")
        } catch (e: SocketTimeoutException) {
            Pair(-1.0, "NO_RESPONSE")
        } catch (e: Exception) {
            Pair(-1.0, classify(e))
        } finally {
            s.close()
        }
    }

    private fun tls(a: InetAddress, p: Int, sni: String, to: Int): String {
        val raw = Socket()
        return try {
            raw.connect(InetSocketAddress(a, p), to)
            raw.soTimeout = to
            val ctx = SSLContext.getInstance("TLS")
            ctx.init(null, trustAll, null)
            val ss = ctx.socketFactory.createSocket(raw, sni, p, true) as SSLSocket
            val prm = ss.sslParameters
            prm.serverNames = listOf(SNIHostName(sni))
            ss.sslParameters = prm
            ss.startHandshake()
            "OK"
        } catch (e: SSLException) {
            val k = classify(e)
            if (k == "ERR") "ALERT" else k
        } catch (e: Exception) {
            classify(e)
        } finally {
            try { raw.close() } catch (_: Exception) {}
        }
    }

    private fun summarize(test: String, rtts: List<Double>, n: Int, kinds: Map<String, Int>, isUdp: Boolean): Row {
        val ok = rtts.size
        val loss = (n - ok) * 100.0 / n
        val avg = if (ok > 0) rtts.average() else 0.0
        var jit = 0.0
        if (ok > 1) jit = (1 until ok).map { abs(rtts[it] - rtts[it - 1]) }.average()
        val fail = kinds.filterKeys { it != "OK" && it != "REPLY" && it != "ICMP_UNREACH" }
            .maxByOrNull { it.value }?.key ?: "-"
        val verdict = when {
            isUdp && ok == 0 -> "NO_RESPONSE_INCONCLUSIVE"
            ok == 0 -> when (fail) {
                "RESET" -> "RESET_DPI_SUSPECT"
                "TIMEOUT" -> "BLOCKED_OR_DROPPED"
                "REFUSED" -> "PORT_CLOSED"
                else -> "UNREACHABLE"
            }
            loss >= 5 -> "PACKET_LOSS"
            jit > maxOf(30.0, avg * 0.5) -> "UNSTABLE_PING"
            else -> "OK"
        }
        val kindsText = kinds.entries.joinToString(" ") { "${it.key}=${it.value}" }
        val detail = "answered $ok/$n   $kindsText"
        val detailFa = "${Fa.verdict(verdict)}\nپاسخ ${ok} از ${n} نمونه   $kindsText"
        return Row(test, verdict, detail, loss, rtts.minOrNull() ?: 0.0, avg, rtts.maxOrNull() ?: 0.0, jit, true,
            detailFa = detailFa)
    }

    fun dns(host: String): Pair<Row, InetAddress?> {
        if (isIp(host)) {
            return Pair(
                Row("DNS", "SKIPPED", "host is already an IP address",
                    detailFa = "میزبان از قبل یک آدرس IP است؛ نیازی به DNS نیست."),
                InetAddress.getByName(host)
            )
        }
        val t0 = System.nanoTime()
        return try {
            val all = InetAddress.getAllByName(host)
            val ms = (System.nanoTime() - t0) / 1e6
            val ips = all.joinToString(", ") { it.hostAddress ?: "" }
            val pick = all.firstOrNull { it is Inet4Address } ?: all[0]
            Pair(
                Row("DNS", "OK", String.format(Locale.US, "%.1f ms -> %s", ms, ips),
                    detailFa = String.format(Locale.US, "ترجمه‌ی دامنه در %.1f میلی‌ثانیه انجام شد: %s", ms, ips)),
                pick
            )
        } catch (e: Exception) {
            Pair(
                Row("DNS", "DNS_FAIL", "cannot resolve $host",
                    detailFa = "دامنه‌ی ${host} resolve نشد."),
                null
            )
        }
    }

    fun tcpPing(a: InetAddress, port: Int, n: Int, progress: (String) -> Unit): Row {
        val rtts = ArrayList<Double>()
        val kinds = HashMap<String, Int>()
        for (i in 1..n) {
            progress("TCP ping $i/$n")
            val (rtt, st) = tcp(a, port, 3000)
            kinds[st] = (kinds[st] ?: 0) + 1
            if (rtt >= 0) rtts.add(rtt)
            Thread.sleep(200)
        }
        return summarize("TCP ping", rtts, n, kinds, false)
    }

    fun udpProbe(a: InetAddress, port: Int, n: Int, payload: ByteArray, progress: (String) -> Unit): Row {
        val rtts = ArrayList<Double>()
        val kinds = HashMap<String, Int>()
        for (i in 1..n) {
            progress("UDP probe $i/$n")
            val (rtt, st) = udp(a, port, 1500, payload)
            kinds[st] = (kinds[st] ?: 0) + 1
            if (rtt >= 0) rtts.add(rtt)
            Thread.sleep(200)
        }
        return summarize("UDP probe", rtts, n, kinds, true)
    }

    fun tlsCheck(a: InetAddress, port: Int, host: String, sniIn: String, progress: (String) -> Unit): Row {
        progress("TLS / SNI check")
        val sni = sniIn.ifBlank { host }
        if (isIp(sni)) {
            return Row("TLS/SNI", "SKIPPED", "enter a domain as host or SNI to run this test",
                detailFa = "برای اجرای این تست، یک دامنه به‌عنوان میزبان یا SNI وارد کنید.")
        }
        val real = tls(a, port, sni, 4000)
        val neutral = tls(a, port, "www.example.com", 4000)
        val bad = setOf("TIMEOUT", "RESET")
        val verdict = when {
            real == "OK" -> "OK"
            real in bad && neutral !in bad -> "SNI_FILTERING"
            real in bad && neutral in bad -> "BLOCKED_OR_RESET_ALL"
            else -> "HANDSHAKE_$real"
        }
        return Row("TLS/SNI", verdict, "sni=$sni: $real   neutral sni: $neutral",
            detailFa = "${Fa.verdict(verdict)}\nنتیجه با SNI واقعی (${sni}): ${real}\nنتیجه با SNI خنثی (www.example.com): ${neutral}")
    }
}
